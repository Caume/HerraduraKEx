/*  package herradura — Herradura Cryptographic Suite shared library v1.9.77
    v1.9.77: HCRED hybrid credential — unified MPCitH prove/verify + issuer binding (TODO #128 Batch 4a).
    v1.8.0: KDF domain constant — RnlKdfSeed: ROL(k,n/8) XOR RnlKdfDC (TODO #38).
    v1.6.1: SternHash ds parameter — closes QRO gap for Theorem 17 (TODO #36).
    v1.6.0: SternHash HFSCX-256 finalizer — eliminates range compression (TODO #43).
    v1.5.41: RnlLift centered rounding (TODO #37).
    v1.5.40: SternApplyPerm made branchless (no branch on secret bits) — TODO #41.
    v1.5.27: extracted from "src/go/herradura_suite.go".

    Provides all crypto primitives (FSCX, GF, NL-FSCX, HKEX-RNL, Stern-F),
    HFSCX-256 hash, HSKE-NL-A1 streaming helpers, and the PEM/DER codec.
    The suite demo, tests, and CLI all import this single package.

    Copyright (C) 2024-2026 Omar Alejandro Herrera Reyna
    Dual-licensed MIT / GPL v3.0 — see repository root LICENSE files.
*/

package herradura

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"log"
	"math"
	"math/big"
	"math/bits"
	"sort"
	"sync"
)

// ---------------------------------------------------------------------------
// BitArray — variable width, big-endian octets (TODO #314 pass 3)
//
// BITARRAY.md is the normative specification; this is its Go port, and
// KAT/bitarray.json is the conformance oracle both are held to.  The C port
// (pass 2, v9.1.0) is the other member of the gating set.
//
// The width is carried WITH the value and is never passed alongside it.  That
// is the whole point of the type: TODO #313's four-way divergence begins with
// two ports that were handed a declared width and ignored it, which is only
// possible when the width and the value can be separated.
//
// Before this pass the Go BitArray was `struct { Val big.Int; size int }`, and
// BITARRAY.md §6.1 records what that cost: Xor did not mask, so a mixed-width
// XOR left Val wider than size claimed and Bytes() then copied NOTHING and read
// back as all zeros — no error, no panic.  math/big is gone from this type.  It
// remains in this package only for objects that are NOT BitArrays (QC-MDPC
// dense polynomials, HCRED's Z_q coefficients, OPRF and threshold scalars),
// which BITARRAY.md does not govern.
//
// The fields are UNEXPORTED on purpose.  Go has no equivalent of pass 2's
// poisoned build, but it has something better for this particular job: making
// Val private turns every one of the 237 sites that reached inside a BitArray
// into a compile error, so the compiler enumerates them rather than a grep.
// ---------------------------------------------------------------------------

// There is deliberately no BAMaxBytes here where herradura.h has BA_MAX_BYTES:
// that constant is the length of C's FIXED capacity buffer, and this port
// allocates exactly nbits/8 octets, so a capacity in bytes has nothing to name.
// Declared anyway it would be a constant no code reads, which is the defect
// TODO #295's parameter-use census exists to catch — and which it caught, on
// the first draft of this pass.

// BAMaxBits is this port's capacity (BITARRAY.md §2: at least 256).  Go could
// allocate exactly nbits/8 octets with no upper bound at all; the cap is kept
// so that all four ports answer E_WIDTH to the same inputs, which is what
// KAT/bitarray.json pins.
const BAMaxBits = 256

// BaStatus is BITARRAY.md §5's closed error set, spelled identically in every
// port.  BaOK is the zero value and never travels inside an error.
type BaStatus string

const (
	BaOK           BaStatus = "BA_OK"
	BaEWidth       BaStatus = "E_WIDTH"
	BaEMixedWidth  BaStatus = "E_MIXED_WIDTH"
	BaELength      BaStatus = "E_LENGTH"
	BaERange       BaStatus = "E_RANGE"
	BaELossy       BaStatus = "E_LOSSY"
	BaEHexDigit    BaStatus = "E_HEXDIGIT"
	BaENoPoly      BaStatus = "E_NO_POLY"
	// BaEEntropy completes §5's set and is never returned here: a short read
	// from the CSPRNG is fatal in this port as it is in C's ba_rand, because
	// NewRandBitArray has no error return and proceeding with partial entropy
	// is the one outcome §4.1 forbids.  The name exists so the set is the
	// same eight in every port, which is what makes a code comparable.
	BaEEntropy     BaStatus = "E_ENTROPY"
)

// BaError carries one of the eight codes plus the operation that raised it.
type BaError struct {
	Code BaStatus
	Op   string
}

func (e *BaError) Error() string { return string(e.Code) + " in " + e.Op }

func baErr(code BaStatus, op string) error { return &BaError{Code: code, Op: op} }

// BaCode reports err's status code, or BaOK for a nil error.  A conformance
// consumer compares this against the vector's expected code; it is also what
// makes "failed for the right reason" distinguishable from "failed".
func BaCode(err error) BaStatus {
	if err == nil {
		return BaOK
	}
	if be, ok := err.(*BaError); ok {
		return be.Code
	}
	return "E_UNKNOWN"
}

// baFail is this port's BA_FAIL: at the protocol layer a width error is a BUG,
// not an input to be handled, and the suite has no error plumbing to thread a
// status through.  The fallible surface is Try*, which returns an error and
// never panics — that is what tests/kat/verify_bitarray_go.go exercises, since a
// conformance vector pins the error CODE and must be able to observe it.
func baFail(err error) {
	if err != nil {
		panic("herradura: " + err.Error())
	}
}

// BitArray is a variable-width bit string: nbits/8 big-endian octets, b[0] the
// most significant.  The octet string is the canonical form and is also the
// suite's wire encoding, so no endianness conversion happens at any I/O
// boundary (BITARRAY.md §1).
type BitArray struct {
	nbits int
	b     []byte
}

// baCheckWidth enforces BITARRAY.md §2: a positive multiple of 8, at least 16
// (fscx reads the octet on both sides of every position), at most the capacity.
func baCheckWidth(n int) BaStatus {
	if n <= 0 || n%8 != 0 {
		return BaEWidth
	}
	if n < 16 {
		return BaEWidth
	}
	if n > BAMaxBits {
		return BaEWidth
	}
	return BaOK
}

// baSameWidth is BITARRAY.md §3: a binary operation REQUIRES equal widths.
// A mismatch is E_MIXED_WIDTH and is never coerced.
func baSameWidth(a, b *BitArray, op string) error {
	if st := baCheckWidth(a.nbits); st != BaOK {
		return baErr(st, op)
	}
	if st := baCheckWidth(b.nbits); st != BaOK {
		return baErr(st, op)
	}
	if a.nbits != b.nbits {
		return baErr(BaEMixedWidth, op)
	}
	return nil
}

// Size returns the bit width.
func (ba *BitArray) Size() int { return ba.nbits }

// nbytes is the one place a width becomes a loop bound.
func (ba *BitArray) nbytes() int { return ba.nbits / 8 }

// TryZero returns an all-zero BitArray of width n (BITARRAY.md §4.1).
func TryZero(n int) (*BitArray, error) {
	if st := baCheckWidth(n); st != BaOK {
		return nil, baErr(st, "zero")
	}
	return &BitArray{nbits: n, b: make([]byte, n/8)}, nil
}

// NewZero is TryZero for a width the caller knows is valid.
func NewZero(n int) *BitArray {
	ba, err := TryZero(n)
	baFail(err)
	return ba
}

// TryFromBytes requires len(data) == n/8 EXACTLY (BITARRAY.md §4.1): a length
// that does not match the declared width is E_LENGTH, not a re-interpretation.
func TryFromBytes(data []byte, n int) (*BitArray, error) {
	if st := baCheckWidth(n); st != BaOK {
		return nil, baErr(st, "from_bytes")
	}
	if len(data) != n/8 {
		return nil, baErr(BaELength, "from_bytes")
	}
	ba := &BitArray{nbits: n, b: make([]byte, n/8)}
	copy(ba.b, data)
	return ba, nil
}

// NewFromBytes interprets the first size/8 bytes of data as a big-endian value
// of that width.  The middle parameter is unused and is kept so the call sites
// this port has carried since v1.3 do not all move in the same commit as the
// representation change; prefer TryFromBytes in new code.
func NewFromBytes(data []byte, _ int, size int) *BitArray {
	ba, err := TryFromBytes(data[:size/8], size)
	baFail(err)
	return ba
}

// TryFromUint rejects v >= 2^n rather than masking (BITARRAY.md §4.1): masking
// is how an out-of-range intermediate becomes a plausible in-range value with
// nothing recording that it happened.
func TryFromUint(v uint64, n int) (*BitArray, error) {
	if st := baCheckWidth(n); st != BaOK {
		return nil, baErr(st, "from_uint")
	}
	if n < 64 && v >= uint64(1)<<uint(n) {
		return nil, baErr(BaERange, "from_uint")
	}
	nb := n / 8
	ba := &BitArray{nbits: n, b: make([]byte, nb)}
	for i := 0; i < 8 && i < nb; i++ {
		ba.b[nb-1-i] = byte(v >> uint(8*i))
	}
	return ba, nil
}

// NewFromUint is TryFromUint for a value the caller knows is in range.
func NewFromUint(v uint64, n int) *BitArray {
	ba, err := TryFromUint(v, n)
	baFail(err)
	return ba
}

// TryToUint is defined for n <= 64 only (BITARRAY.md §4.1).  That bound was
// found by pass 2 and is a correction to the specification rather than a
// concession to C: a port with no bignum cannot return a 256-bit integer, and
// requiring it would force back in the dependency this type exists to remove.
func (ba *BitArray) TryToUint() (uint64, error) {
	if st := baCheckWidth(ba.nbits); st != BaOK {
		return 0, baErr(st, "to_uint")
	}
	nb := ba.nbytes()
	i := 0
	if nb > 8 {
		for ; i < nb-8; i++ {
			if ba.b[i] != 0 {
				return 0, baErr(BaERange, "to_uint")
			}
		}
	}
	var v uint64
	for ; i < nb; i++ {
		v = v<<8 | uint64(ba.b[i])
	}
	return v, nil
}

// LowUint64 returns the LOW 64 bits, discarding anything above them.  This is
// NOT BITARRAY.md's to_uint and is deliberately named so: to_uint reports
// E_RANGE above 64 bits, while several protocol sites want an explicit
// truncation to a machine word.  Spelling the two differently is what keeps
// "the value fits" and "take the low word" from being the same call.
func (ba *BitArray) LowUint64() uint64 {
	nb := ba.nbytes()
	first := nb - 8
	if first < 0 {
		first = 0
	}
	var v uint64
	for i := first; i < nb; i++ {
		v = v<<8 | uint64(ba.b[i])
	}
	return v
}

func baHexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// TryFromHex requires exactly n/4 hex digits (BITARRAY.md §4.1).
func TryFromHex(s string, n int) (*BitArray, error) {
	if st := baCheckWidth(n); st != BaOK {
		return nil, baErr(st, "from_hex")
	}
	if len(s) != n/4 {
		return nil, baErr(BaELength, "from_hex")
	}
	nb := n / 8
	ba := &BitArray{nbits: n, b: make([]byte, nb)}
	for i := 0; i < nb; i++ {
		hi, lo := baHexVal(s[2*i]), baHexVal(s[2*i+1])
		if hi < 0 || lo < 0 {
			return nil, baErr(BaEHexDigit, "from_hex")
		}
		ba.b[i] = byte(hi<<4 | lo)
	}
	return ba, nil
}

// MustFromHex is TryFromHex for a literal the caller knows is well formed.
func MustFromHex(s string, n int) *BitArray {
	ba, err := TryFromHex(s, n)
	baFail(err)
	return ba
}

// Hex returns exactly size/4 lowercase zero-padded hex digits.
func (ba *BitArray) Hex() string {
	const digits = "0123456789abcdef"
	out := make([]byte, 2*ba.nbytes())
	for i, v := range ba.b[:ba.nbytes()] {
		out[2*i] = digits[v>>4]
		out[2*i+1] = digits[v&0xF]
	}
	return string(out)
}

// Bytes returns the value as a big-endian byte slice of exactly size/8 bytes.
// It is a COPY: the octet string is the canonical form, and handing out the
// backing array would make every caller a potential mutator of it.
func (ba *BitArray) Bytes() []byte {
	out := make([]byte, ba.nbytes())
	copy(out, ba.b)
	return out
}

// Copy returns a value-distinct equal BitArray.
func (ba *BitArray) Copy() *BitArray {
	out := &BitArray{nbits: ba.nbits, b: make([]byte, len(ba.b))}
	copy(out.b, ba.b)
	return out
}

// NewRandBitArray generates a cryptographically random bit string.  A short
// read is fatal rather than partial entropy (BITARRAY.md §4.1).
func NewRandBitArray(bitlength int) *BitArray {
	ba := NewZero(bitlength)
	if _, err := rand.Read(ba.b); err != nil {
		log.Fatalf("ERROR while generating random string: %s", err)
	}
	return ba
}

// ── bitwise (BITARRAY.md §4.2) ─────────────────────────────────────────────

func (ba *BitArray) binop(other *BitArray, op string, f func(x, y byte) byte) (*BitArray, error) {
	if err := baSameWidth(ba, other, op); err != nil {
		return nil, err
	}
	out := &BitArray{nbits: ba.nbits, b: make([]byte, ba.nbytes())}
	for i := range out.b {
		out.b[i] = f(ba.b[i], other.b[i])
	}
	return out, nil
}

// TryXor returns ba XOR other, or E_MIXED_WIDTH.
func (ba *BitArray) TryXor(other *BitArray) (*BitArray, error) {
	return ba.binop(other, "xor", func(x, y byte) byte { return x ^ y })
}

// TryAnd returns ba AND other, or E_MIXED_WIDTH.
func (ba *BitArray) TryAnd(other *BitArray) (*BitArray, error) {
	return ba.binop(other, "and", func(x, y byte) byte { return x & y })
}

// TryOr returns ba OR other, or E_MIXED_WIDTH.
func (ba *BitArray) TryOr(other *BitArray) (*BitArray, error) {
	return ba.binop(other, "or", func(x, y byte) byte { return x | y })
}

// Xor returns ba XOR other.  A width mismatch is a bug and panics; before this
// pass it returned all zeros in silence (BITARRAY.md §6.1).
func (ba *BitArray) Xor(other *BitArray) *BitArray {
	out, err := ba.TryXor(other)
	baFail(err)
	return out
}

// And returns ba AND other.
func (ba *BitArray) And(other *BitArray) *BitArray {
	out, err := ba.TryAnd(other)
	baFail(err)
	return out
}

// Or returns ba OR other.
func (ba *BitArray) Or(other *BitArray) *BitArray {
	out, err := ba.TryOr(other)
	baFail(err)
	return out
}

// TryNot returns the octetwise complement over all size/8 octets.
func (ba *BitArray) TryNot() (*BitArray, error) {
	if st := baCheckWidth(ba.nbits); st != BaOK {
		return nil, baErr(st, "not")
	}
	out := &BitArray{nbits: ba.nbits, b: make([]byte, ba.nbytes())}
	for i := range out.b {
		out.b[i] = ^ba.b[i]
	}
	return out, nil
}

// Not returns the octetwise complement.
func (ba *BitArray) Not() *BitArray {
	out, err := ba.TryNot()
	baFail(err)
	return out
}

// ── rotation and shift (BITARRAY.md §4.3) ──────────────────────────────────

// RotateLeft rotates ba left by n positions; negative n rotates right.  n is
// reduced modulo the width MATHEMATICALLY — Go's % can return a negative
// remainder and must be corrected, which the specification says out loud
// because a port that does not is a silent divergence.
func (ba *BitArray) RotateLeft(n int) *BitArray {
	if st := baCheckWidth(ba.nbits); st != BaOK {
		baFail(baErr(st, "rot_left"))
	}
	size := ba.nbits
	s := ((n % size) + size) % size
	nb := ba.nbytes()
	out := &BitArray{nbits: size, b: make([]byte, nb)}
	byteShift, bitShift := s>>3, s&7
	if bitShift == 0 {
		for i := 0; i < nb; i++ {
			out.b[i] = ba.b[(i+byteShift)%nb]
		}
		return out
	}
	rsh := uint(8 - bitShift)
	for i := 0; i < nb; i++ {
		hi := ba.b[(i+byteShift)%nb]
		lo := ba.b[(i+byteShift+1)%nb]
		out.b[i] = byte(hi<<uint(bitShift)) | byte(lo>>rsh)
	}
	return out
}

// RotateRight rotates ba right by n positions (BITARRAY.md §4.3: the opposite
// rotation, so RotateRight(s) == RotateLeft(-s) exactly).
func (ba *BitArray) RotateRight(n int) *BitArray { return ba.RotateLeft(-n) }

// TryShl is a NUMERIC left shift within the width: bits past the top are
// DISCARDED, vacated positions are ZERO, and k >= size yields zero.  That last
// clause is stated rather than assumed because the expression is undefined
// behaviour in C, a panic in Go, 0 in Python and a rotation in Java.
func (ba *BitArray) TryShl(k int) (*BitArray, error) {
	if st := baCheckWidth(ba.nbits); st != BaOK {
		return nil, baErr(st, "shl")
	}
	if k < 0 {
		return nil, baErr(BaERange, "shl")
	}
	nb := ba.nbytes()
	out := &BitArray{nbits: ba.nbits, b: make([]byte, nb)}
	if k >= ba.nbits {
		return out, nil
	}
	byteShift, bitShift := k/8, k%8
	if bitShift == 0 {
		copy(out.b[:nb-byteShift], ba.b[byteShift:])
		return out, nil
	}
	for i := 0; i < nb-byteShift-1; i++ {
		out.b[i] = byte(ba.b[i+byteShift]<<uint(bitShift)) |
			byte(ba.b[i+byteShift+1]>>uint(8-bitShift))
	}
	out.b[nb-byteShift-1] = byte(ba.b[nb-1] << uint(bitShift))
	return out, nil
}

// TryShr is a NUMERIC right shift within the width; see TryShl.
func (ba *BitArray) TryShr(k int) (*BitArray, error) {
	if st := baCheckWidth(ba.nbits); st != BaOK {
		return nil, baErr(st, "shr")
	}
	if k < 0 {
		return nil, baErr(BaERange, "shr")
	}
	nb := ba.nbytes()
	out := &BitArray{nbits: ba.nbits, b: make([]byte, nb)}
	if k >= ba.nbits {
		return out, nil
	}
	byteShift, bitShift := k/8, k%8
	if bitShift == 0 {
		copy(out.b[byteShift:], ba.b[:nb-byteShift])
		return out, nil
	}
	for i := nb - 1; i > byteShift; i-- {
		out.b[i] = byte(ba.b[i-byteShift]>>uint(bitShift)) |
			byte(ba.b[i-byteShift-1]<<uint(8-bitShift))
	}
	out.b[byteShift] = byte(ba.b[0] >> uint(bitShift))
	return out, nil
}

// Shl is TryShl for a distance the caller knows is non-negative.
func (ba *BitArray) Shl(k int) *BitArray {
	out, err := ba.TryShl(k)
	baFail(err)
	return out
}

// Shr is TryShr for a distance the caller knows is non-negative.
func (ba *BitArray) Shr(k int) *BitArray {
	out, err := ba.TryShr(k)
	baFail(err)
	return out
}

// ── width change (BITARRAY.md §4.4) ────────────────────────────────────────

// TryTruncate keeps the HIGH m bits — the big-endian PREFIX.  That rule settles
// TODO #313's split, and Go was the outlier it settles against: this port's
// RnlKdfSeed took RnlKdfDC[32-n/8:], the LOW octets.  It is the
// representation-natural rule, because truncating a big-endian octet string is
// a SLICE where low-bit truncation is arithmetic, and arithmetic is where the
// four ports diverged.
func (ba *BitArray) TryTruncate(m int) (*BitArray, error) {
	if st := baCheckWidth(m); st != BaOK {
		return nil, baErr(st, "truncate")
	}
	if st := baCheckWidth(ba.nbits); st != BaOK {
		return nil, baErr(st, "truncate")
	}
	if m > ba.nbits {
		return nil, baErr(BaEWidth, "truncate")
	}
	out := &BitArray{nbits: m, b: make([]byte, m/8)}
	copy(out.b, ba.b[:m/8])
	return out, nil
}

// TryExtend appends (m-size)/8 zero octets on the LOW side.
func (ba *BitArray) TryExtend(m int) (*BitArray, error) {
	if st := baCheckWidth(m); st != BaOK {
		return nil, baErr(st, "extend")
	}
	if st := baCheckWidth(ba.nbits); st != BaOK {
		return nil, baErr(st, "extend")
	}
	if m < ba.nbits {
		return nil, baErr(BaEWidth, "extend")
	}
	out := &BitArray{nbits: m, b: make([]byte, m/8)}
	copy(out.b, ba.b[:ba.nbytes()])
	return out, nil
}

// TryResizeExact is the operation protocol code should reach for: a narrowing
// that would discard a set bit is E_LOSSY, not a result.
func (ba *BitArray) TryResizeExact(m int) (*BitArray, error) {
	if st := baCheckWidth(m); st != BaOK {
		return nil, baErr(st, "resize_exact")
	}
	if st := baCheckWidth(ba.nbits); st != BaOK {
		return nil, baErr(st, "resize_exact")
	}
	if m >= ba.nbits {
		return ba.TryExtend(m)
	}
	for i := m / 8; i < ba.nbytes(); i++ {
		if ba.b[i] != 0 {
			return nil, baErr(BaELossy, "resize_exact")
		}
	}
	return ba.TryTruncate(m)
}

// Truncate is TryTruncate for a width the caller knows is valid.
func (ba *BitArray) Truncate(m int) *BitArray {
	out, err := ba.TryTruncate(m)
	baFail(err)
	return out
}

// Extend is TryExtend for a width the caller knows is valid.
func (ba *BitArray) Extend(m int) *BitArray {
	out, err := ba.TryExtend(m)
	baFail(err)
	return out
}

// ── comparison and inspection (BITARRAY.md §4.5) ───────────────────────────

// Equal reports whether ba and other have the same size AND value.  A width
// mismatch is false rather than an error: an equality test is a question, not
// an operation on a shared width.  Constant-time in the values — every octet is
// accumulated, with no early exit.
func (ba *BitArray) Equal(other *BitArray) bool {
	if ba.nbits != other.nbits {
		return false
	}
	var diff byte
	for i := 0; i < ba.nbytes(); i++ {
		diff |= ba.b[i] ^ other.b[i]
	}
	return diff == 0
}

// TryCompare returns -1/0/+1, unsigned big-endian lexicographic.  Constant-time
// in the values: it scans every octet and folds, with no early exit.
func (ba *BitArray) TryCompare(other *BitArray) (int, error) {
	if err := baSameWidth(ba, other, "compare"); err != nil {
		return 0, err
	}
	res := 0
	for i := 0; i < ba.nbytes(); i++ {
		gt, lt := 0, 0
		if ba.b[i] > other.b[i] {
			gt = 1
		}
		if ba.b[i] < other.b[i] {
			lt = 1
		}
		undecided := 0
		if res == 0 {
			undecided = 1
		}
		res += undecided * (gt - lt)
	}
	return res, nil
}

// Cmp is TryCompare for operands the caller knows share a width.
func (ba *BitArray) Cmp(other *BitArray) int {
	v, err := ba.TryCompare(other)
	baFail(err)
	return v
}

// IsZero reports whether every active octet is zero, without an early exit.
func (ba *BitArray) IsZero() bool {
	var acc byte
	for i := 0; i < ba.nbytes(); i++ {
		acc |= ba.b[i]
	}
	return acc == 0
}

// Popcount returns the number of set bits over all size/8 octets.
func (ba *BitArray) Popcount() int {
	cnt := 0
	for i := 0; i < ba.nbytes(); i++ {
		cnt += bits.OnesCount8(ba.b[i])
	}
	return cnt
}

// TryBit returns bit i counted from the LSB: i = 0 is the low bit of the last
// octet.  An index at or above the width is E_RANGE.
func (ba *BitArray) TryBit(i int) (int, error) {
	if st := baCheckWidth(ba.nbits); st != BaOK {
		return 0, baErr(st, "bit")
	}
	if i < 0 || i >= ba.nbits {
		return 0, baErr(BaERange, "bit")
	}
	return int(ba.b[ba.nbytes()-1-i/8]>>uint(i%8)) & 1, nil
}

// Bit is TryBit for an index the caller knows is in range.
func (ba *BitArray) Bit(i int) int {
	v, err := ba.TryBit(i)
	baFail(err)
	return v
}

// SetBit sets bit i (LSB-indexed) to v IN PLACE.  The mutating form exists
// because the permutation and syndrome loops build a value bit by bit, and a
// copy per bit is n allocations for one result.
func (ba *BitArray) SetBit(i, v int) {
	if i < 0 || i >= ba.nbits {
		baFail(baErr(BaERange, "set_bit"))
	}
	idx, off := ba.nbytes()-1-i/8, uint(i%8)
	ba.b[idx] = ba.b[idx]&^(1<<off) | byte(v&1)<<off
}

// FlipBit returns a copy with bit pos toggled.
func (ba *BitArray) FlipBit(pos int) *BitArray {
	out := ba.Copy()
	out.SetBit(pos, out.Bit(pos)^1)
	return out
}

// Format implements fmt.Formatter for zero-padded hex output (%x).  The verb is
// ignored, as it was before TODO #314 pass 3: a BitArray has one rendering, and
// it is exactly size/4 lowercase hex digits.
func (ba *BitArray) Format(f fmt.State, verb rune) {
	_ = verb
	fmt.Fprint(f, ba.Hex())
}

// ── integer arithmetic within the width ────────────────────────────────────
//
// NOT part of BITARRAY.md, which specifies a BIT-STRING type: these are the Go
// counterparts of herradura.h's ba_add256 / ba_sub256 / ba_mul256, and they
// exist for the same reason those do — NL-FSCX v1/v2 carry integer addition
// into the round function, and HPKS needs Schnorr arithmetic modulo 2^n - 1.
// Keeping them here rather than converting to math/big at each site is the
// whole point of the pass: a round trip through a bignum is where a width gets
// lost.  All are mod 2^n at the operands' common width.

// AddMod2n returns (ba + other) mod 2^size.
func (ba *BitArray) AddMod2n(other *BitArray) *BitArray {
	baFail(baSameWidth(ba, other, "add"))
	nb := ba.nbytes()
	out := &BitArray{nbits: ba.nbits, b: make([]byte, nb)}
	carry := uint16(0)
	for i := nb - 1; i >= 0; i-- {
		s := uint16(ba.b[i]) + uint16(other.b[i]) + carry
		out.b[i] = byte(s)
		carry = s >> 8
	}
	return out
}

// SubMod2n returns (ba - other) mod 2^size.
func (ba *BitArray) SubMod2n(other *BitArray) *BitArray {
	baFail(baSameWidth(ba, other, "sub"))
	nb := ba.nbytes()
	out := &BitArray{nbits: ba.nbits, b: make([]byte, nb)}
	borrow := int16(0)
	for i := nb - 1; i >= 0; i-- {
		s := int16(ba.b[i]) - int16(other.b[i]) - borrow
		out.b[i] = byte(s & 0xFF)
		if s < 0 {
			borrow = 1
		} else {
			borrow = 0
		}
	}
	return out
}

// MulMod2n returns (ba * other) mod 2^size.
func (ba *BitArray) MulMod2n(other *BitArray) *BitArray {
	baFail(baSameWidth(ba, other, "mul"))
	nb := ba.nbytes()
	acc := make([]uint64, nb)
	for i := 0; i < nb; i++ {
		for j := 0; j < nb-i; j++ {
			acc[nb-1-i-j] += uint64(ba.b[nb-1-i]) * uint64(other.b[nb-1-j])
		}
	}
	out := &BitArray{nbits: ba.nbits, b: make([]byte, nb)}
	carry := uint64(0)
	for i := nb - 1; i >= 0; i-- {
		s := acc[i] + carry
		out.b[i] = byte(s)
		carry = s >> 8
	}
	return out
}

// AddUint returns (ba + v) mod 2^size for a small non-negative v.
func (ba *BitArray) AddUint(v uint64) *BitArray {
	return ba.AddMod2n(NewFromUint(v, ba.nbits))
}

// XorUint returns ba XOR v, with v taken as a value of ba's own width.
func (ba *BitArray) XorUint(v uint64) *BitArray {
	return ba.Xor(NewFromUint(v, ba.nbits))
}

// ── the math/big boundary ──────────────────────────────────────────────────
//
// math/big no longer implements the BitArray, but it still REPRESENTS objects
// BITARRAY.md does not govern: QC-MDPC dense polynomials (r = 12323 bits, far
// past this port's capacity and not a bit-string of a protocol width), Stern
// and HCRED syndromes, HCRED's Z_q coefficients, and the OPRF and threshold
// scalars.  These two functions are the ONLY door between the two worlds, and
// they are named so the boundary can be counted: `grep -c NewBitArray\|BigInt`
// is the size of the remaining bignum surface, which was 237 reach-ins before
// this pass and is a door afterwards.

func bitArrayMask(size int) *big.Int {
	mask := new(big.Int).Lsh(big.NewInt(1), uint(size))
	return mask.Sub(mask, big.NewInt(1))
}

// NewBitArray creates a BitArray of the given width from a *big.Int, masking to
// that width.  See the boundary note above.
func NewBitArray(size int, val *big.Int) *BitArray {
	ba := NewZero(size)
	v := new(big.Int).And(val, bitArrayMask(size))
	v.FillBytes(ba.b)
	return ba
}

// BigInt returns the value as a *big.Int.  See the boundary note above.
func (ba *BitArray) BigInt() *big.Int {
	return new(big.Int).SetBytes(ba.b[:ba.nbytes()])
}

// CountBits counts set bits in a *big.Int.
func CountBits(x *big.Int) int {
	count := 0
	for _, b := range x.Bytes() {
		for b != 0 {
			count += int(b & 1)
			b >>= 1
		}
	}
	return count
}

// ---------------------------------------------------------------------------
// FSCX (classical — linear map M = I+ROL+ROR over GF(2))
// ---------------------------------------------------------------------------

// TryFscx computes one step of the Full Surroundings Cyclic XOR at the
// operands' common width, or E_MIXED_WIDTH (BITARRAY.md §4.6).  The fallible
// form exists because KAT/bitarray.json pins the mixed-width case as an error
// CODE and a conformance consumer must be able to observe it.
func TryFscx(a, b *BitArray) (*BitArray, error) {
	if err := baSameWidth(a, b, "fscx"); err != nil {
		return nil, err
	}
	return Fscx(a, b), nil
}

// Fscx computes one step of the Full Surroundings Cyclic XOR.
func Fscx(a, b *BitArray) *BitArray {
	return a.Xor(b).
		Xor(a.RotateLeft(1)).Xor(b.RotateLeft(1)).
		Xor(a.RotateLeft(-1)).Xor(b.RotateLeft(-1))
}

// ── Closed-form FSCX_REVOLVE (TODO #213) ────────────────────────────────────
//
// FSCX and FSCX_REVOLVE keep their definitions exactly; this is an evaluation
// strategy, not a redefinition, and it is bit-identical to the loop it replaces.
//
// Identify an n-bit BitArray with a polynomial in GF(2)[x]/(x^n + 1) (bit j <->
// coefficient of x^j), so RotateLeft(v, s) = x^s * v. Then
//
//	Fscx(A, B) = M * (A + B),   M = 1 + x + x^(n-1)
//
// and iterating with B held constant telescopes to
//
//	FscxRevolve(A, B, i) = M^i * A + T_i * B,   T_i = M * S_i
//
// In characteristic 2 squaring is the Frobenius endomorphism, so M^(2^u) =
// 1 + x^(2^u) + x^-(2^u) stays a THREE-term polynomial however large u gets.
// Multiplying by it is two rotations and two XORs — one Fscx step with stride
// 2^u instead of 1 — so no dense polynomial multiplication appears anywhere.
// M^i costs one sparse step per set bit of i; S_i = sum_{j=0..i-1} M^j costs
// one sparse step per bit of i plus one more per set bit. At n=256 that is 10
// sparse steps for i = n/4 = 64 (encrypt) and 13 for r = 3n/4 = 192 (decrypt),
// against 64 and 192 Fscx rounds. S_i and T_i are named as in
// SecurityProofsCode/fscx_revolve_corank.py.
//
// Only classical FSCX_REVOLVE telescopes this way. The NL-FSCX variants are
// non-linear by construction and stay iterative.

// mPow2Mul returns v * M^(2^u) in GF(2)[x]/(x^n + 1), i.e.
// v ^ ROL(v, s) ^ ROR(v, s) with s = 2^u mod n passed in already reduced. When
// s == 0 the three terms collapse to 1 + 1 + 1 = 1 and v is returned unchanged.
func mPow2Mul(v *BitArray, s int) *BitArray {
	if s == 0 {
		return v
	}
	return v.Xor(v.RotateLeft(s)).Xor(v.RotateLeft(-s))
}

// onePlusMPow2Mul returns v * (1 + M^(2^u)) = ROL(v, s) ^ ROR(v, s). The
// constant terms cancel, so this is sparser still: two rotations and one XOR.
// s == 0 makes the factor 1 + 1 = 0.
func onePlusMPow2Mul(v *BitArray, s int) *BitArray {
	if s == 0 {
		return NewZero(v.Size())
	}
	return v.RotateLeft(s).Xor(v.RotateLeft(-s))
}

// FscxRevolve iterates Fscx steps times with B held constant. Evaluated in
// closed form — O(log steps) rotate-XOR steps, bit-identical to the O(steps)
// loop (TODO #213).
func FscxRevolve(a, b *BitArray, steps int) *BitArray {
	// Below the measured crossover the plain loop is cheaper — the closed form
	// pays a fixed setup a single Fscx round has not earned back. A tuning
	// constant, not a semantic one: both branches produce identical bits. Go's
	// crossover sits at 1 rather than C's 8 because a Go Fscx round allocates
	// several big.Ints while a C round is 32 bytes of register work.
	if steps <= 1 {
		r := a.Copy()
		for i := 0; i < steps; i++ {
			r = Fscx(r, b)
		}
		return r
	}
	n := a.Size()

	// M^steps * A, building the stride table 2^u mod n by doubling as we go so
	// nothing overflows for a large step count.
	acc := a.Copy()
	var strides []int
	s := 1 % n
	for rem := steps; rem != 0; rem >>= 1 {
		strides = append(strides, s)
		if rem&1 == 1 {
			acc = mPow2Mul(acc, s)
		}
		s = (s * 2) % n
	}

	// S_steps * B, from the recurrence
	//
	//	S_k(Y) = (1 + Y) * S_{k/2}(Y^2) + [k odd] * (Y^2)^(k/2)
	//
	// walked from the deepest level up. With Y = M^(2^u) at level u both
	// multipliers are sparse, and k at level u is just steps >> u. sAcc carries
	// S_k(Y) * B; q carries the correction term (Y^2)^(k/2) * B.
	sAcc, q := NewZero(n), b.Copy() // S_0 = 0 ; M^0 * B = B
	for u := len(strides) - 1; u >= 0; u-- {
		sAcc = onePlusMPow2Mul(sAcc, strides[u])
		if (steps>>uint(u))&1 == 1 {
			sAcc = sAcc.Xor(q)
			q = mPow2Mul(q, strides[u])
		}
	}

	// T_steps * B = M * (S_steps * B)
	return acc.Xor(mPow2Mul(sAcc, strides[0]))
}

// HskeOtpEncrypt is HSKE-OTP (TODO #444): HSKE at the odd step split
// (n/4 + 1, 3n/4 - 1), (65, 191) at n = 256.  The key map then has full rank,
// so one-time use is Shannon-perfect (SecurityProofs-1.md 1.3.2); it is still
// affine in the key, so a known plaintext or a reused key breaks it.  DEMO-ONLY.
func HskeOtpEncrypt(pt, key *BitArray) *BitArray {
	return FscxRevolve(pt, key, pt.Size()/4+1)
}

// HskeOtpDecrypt inverts HskeOtpEncrypt.
func HskeOtpDecrypt(ct, key *BitArray) *BitArray {
	return FscxRevolve(ct, key, 3*ct.Size()/4-1)
}

// ---------------------------------------------------------------------------
// GF(2^n) field arithmetic
// ---------------------------------------------------------------------------

// GfPoly is the primitive polynomial for each supported width (BITARRAY.md
// §4.6).  A width with no entry is E_NO_POLY — never a default.  Before this
// pass the same table was a map[int]*big.Int threaded through every GF call as
// a `poly` parameter; the width now selects it, which is one fewer thing a
// caller can get wrong and the reason the parameter is gone.
var gfPolyTable = map[int]uint64{
	32:  0x00400007,
	64:  0x0000001B,
	128: 0x00000087,
	256: 0x00000425,
}

// BaGfPoly returns the primitive polynomial for width n, or E_NO_POLY.
func BaGfPoly(n int) (*BitArray, error) {
	v, ok := gfPolyTable[n]
	if !ok {
		return nil, baErr(BaENoPoly, "gf_poly")
	}
	return TryFromUint(v, n)
}

// GfGen is the generator element g=3 of GF(2^n)*.
const GfGen = 3

// GfGenBA is GfGen as a BitArray of width n.
func GfGenBA(n int) *BitArray { return NewFromUint(GfGen, n) }

// GfGenIndex is the index of g's subgroup in GF(2^n)* per width (TODO #423): g
// generates the whole group at n = 64 and 256, but a subgroup of index 15 at
// n = 32 and index 3 at n = 128 (under GfPoly).  g^s depends on s mod ord(g)
// only, so an HPKS scalar is reduced below ord(g) when signed and must lie
// below it when verified.
var GfGenIndex = map[int]int64{32: 15, 64: 1, 128: 3, 256: 1}

// GfGenOrder returns ord(g) = (2^n - 1) / GfGenIndex[n] (TODO #423).
func GfGenOrder(n int) *big.Int {
	full := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(n)), big.NewInt(1))
	return full.Div(full, big.NewInt(GfGenIndex[n]))
}

// TryGfMul computes a·b in GF(2^n) (carryless multiply mod the width's
// primitive polynomial).  BITARRAY.md §4.6; the schedule consumes b from the
// LSB up while doubling a, both constant-time in the operands.
func TryGfMul(a, b *BitArray) (*BitArray, error) {
	if err := baSameWidth(a, b, "gf_mul"); err != nil {
		return nil, err
	}
	n, nb := a.Size(), a.nbytes()
	poly, err := BaGfPoly(n)
	if err != nil {
		return nil, err
	}
	r := NewZero(n)
	aa, bb := a.Copy(), b.Copy()
	for i := 0; i < n; i++ {
		bitMask := byte(0) - (bb.b[nb-1] & 1)
		for k := 0; k < nb; k++ {
			r.b[k] ^= aa.b[k] & bitMask
		}
		carryMask := byte(0) - (aa.b[0] >> 7)
		aa = aa.Shl(1)
		for k := 0; k < nb; k++ {
			aa.b[k] ^= poly.b[k] & carryMask
		}
		bb = bb.Shr(1)
	}
	return r, nil
}

// TryGfPow computes base^e in GF(2^n) for a machine-word exponent
// (BITARRAY.md §4.6).  GfPowBA is the protocol form, whose exponent is a
// full-width BitArray.
func TryGfPow(base *BitArray, e uint64) (*BitArray, error) {
	n := base.Size()
	if st := baCheckWidth(n); st != BaOK {
		return nil, baErr(st, "gf_pow")
	}
	if _, err := BaGfPoly(n); err != nil {
		return nil, err
	}
	r, err := TryFromUint(1, n)
	if err != nil {
		return nil, err
	}
	bb := base.Copy()
	for e != 0 {
		if e&1 == 1 {
			if r, err = TryGfMul(r, bb); err != nil {
				return nil, err
			}
		}
		if bb, err = TryGfMul(bb, bb); err != nil {
			return nil, err
		}
		e >>= 1
	}
	return r, nil
}

// gfMulBig and gfPowBig are the math/big boundary for the OPRF and threshold
// layers, whose scalars are *big.Int by their own protocol definitions (an
// OPRF blinding factor is a group exponent, not a protocol-width bit string).
// They exist so those layers reach GF(2^n) through the ONE implementation
// rather than keeping a second one: BITARRAY.md's "what must not happen" is a
// fifth implementation standing beside the four, and the same rule applies
// within a port.
func gfMulBig(a, b *big.Int, n int) *big.Int {
	return GfMul(NewBitArray(n, a), NewBitArray(n, b)).BigInt()
}

func gfPowBig(base, exp *big.Int, n int) *big.Int {
	return GfPow(NewBitArray(n, base), NewBitArray(n, exp)).BigInt()
}

// GfMul computes a·b in GF(2^n) at the operands' common width.
func GfMul(a, b *BitArray) *BitArray {
	out, err := TryGfMul(a, b)
	baFail(err)
	return out
}

// GfPow computes base^exp in GF(2^n) using square-and-multiply, with the
// exponent a full-width BitArray (herradura.h's gf_pow_ba).
// SA-02/05: iterates exactly n times — no early exit on leading zero bits of
// exp, so the loop count does not leak exp's bit-length.  Residual: the per-bit
// conditional multiply still leaks individual exp bits.
func GfPow(base, exp *BitArray) *BitArray {
	n := base.Size()
	r := NewFromUint(1, n)
	bb := base.Copy()
	for i := 0; i < n; i++ { // fixed n iterations — no early exit
		if exp.Bit(i) == 1 {
			r = GfMul(r, bb)
		}
		bb = GfMul(bb, bb)
	}
	return r
}

// ---------------------------------------------------------------------------
// Guarded classical protocol API (TODO #144; mirrors herradura.h's
// gf_pub_is_valid + hkex_gf_agree/hpks_verify/hpke_encrypt/hpke_decrypt,
// TODO #131). Downstream callers should use these instead of the raw
// GfPow/FscxRevolve math directly, since they reject a degenerate
// GF(2^n)* public element (additive zero or the multiplicative identity
// g^0=1) that would otherwise let an attacker trivially forge Schnorr
// signatures or decrypt/exchange keys.
// ---------------------------------------------------------------------------

// ── Schnorr arithmetic modulo 2^n - 1 ──────────────────────────────────────
//
// The Go counterparts of herradura.h's ba_mul_mod_ord / ba_sub_mod_ord, ported
// rather than re-derived.  Before this pass these three lines were
// `new(big.Int).Mod(new(big.Int).Sub(...), ord)` — correct, and a dependency on
// a bignum whose reduction schedule this project does not control.  2^n - 1 is
// the modulus, so folding the high half into the low one and mapping the
// all-ones residue to zero is the whole reduction.

// MulModOrd returns (ba * other) mod (2^size - 1).
// SA-04: no early exit anywhere — the loops and the carry propagation are
// unconditional so execution time does not leak zero bytes of a private scalar.
func (ba *BitArray) MulModOrd(other *BitArray) *BitArray {
	baFail(baSameWidth(ba, other, "mul_mod_ord"))
	nb := ba.nbytes()
	fb := make([]byte, 2*nb) // little-endian 2n-bit product
	for i := 0; i < nb; i++ {
		ai := ba.b[nb-1-i]
		carry := uint16(0)
		for j := 0; j < nb; j++ {
			prod := uint16(ai)*uint16(other.b[nb-1-j]) + uint16(fb[i+j]) + carry
			fb[i+j] = byte(prod)
			carry = prod >> 8
		}
		for k := i + nb; k < 2*nb; k++ {
			s := uint16(fb[k]) + carry
			fb[k] = byte(s)
			carry = s >> 8
		}
	}
	lo := make([]byte, nb)
	carry := uint16(0)
	for i := 0; i < nb; i++ {
		s := uint16(fb[i]) + uint16(fb[nb+i]) + carry
		lo[i] = byte(s)
		carry = s >> 8
	}
	if carry != 0 {
		carry = 1
		for i := 0; i < nb; i++ {
			s := uint16(lo[i]) + carry
			lo[i] = byte(s)
			carry = s >> 8
		}
		if carry != 0 {
			for i := range lo {
				lo[i] = 0
			}
			lo[0] = 1
		}
	} else {
		allFF := true
		for i := 0; i < nb; i++ {
			allFF = allFF && lo[i] == 0xFF
		}
		if allFF {
			for i := range lo {
				lo[i] = 0
			}
		}
	}
	out := NewZero(ba.Size())
	for i := 0; i < nb; i++ {
		out.b[nb-1-i] = lo[i]
	}
	return out
}

// SubModOrd returns (ba - other) mod (2^size - 1).
func (ba *BitArray) SubModOrd(other *BitArray) *BitArray {
	baFail(baSameWidth(ba, other, "sub_mod_ord"))
	nb := ba.nbytes()
	out := NewZero(ba.Size())
	borrow := int16(0)
	for i := nb - 1; i >= 0; i-- {
		d := int16(ba.b[i]) - int16(other.b[i]) + borrow
		out.b[i] = byte(d)
		borrow = d >> 8
	}
	if borrow != 0 {
		sub1 := uint16(1)
		for i := nb - 1; i >= 0; i-- {
			d := uint16(out.b[i]) - sub1
			out.b[i] = byte(d)
			sub1 = (d >> 8) & 1
		}
	}
	allFF := true
	for i := 0; i < nb; i++ {
		allFF = allFF && out.b[i] == 0xFF
	}
	if allFF {
		for i := range out.b {
			out.b[i] = 0
		}
	}
	return out
}

// GfPubIsValid rejects the additive zero and the multiplicative identity
// (g^0=1): a degenerate GF(2^n)* public element that collapses
// HKEX-GF/HPKS/HPKE to trivially forgeable/decryptable cases.
func GfPubIsValid(pub *BitArray) bool {
	return !pub.IsZero() && !pub.Equal(NewFromUint(1, pub.Size()))
}

// HkexGfAgree computes the HKEX-GF shared secret theirPub^myPriv, rejecting
// a degenerate peer public key before agreement. Returns (shared, ok).
func HkexGfAgree(myPriv, theirPub *BitArray) (*BitArray, bool) {
	if !GfPubIsValid(theirPub) {
		return nil, false
	}
	return GfPow(theirPub, myPriv), true
}

// HpksSign produces an HPKS Schnorr signature on msg under the private key
// priv, drawing its own nonce k: R = g^k, e = FscxRevolve(R, msg, n/4),
// s = (k - priv*e) mod (2^n - 1).  Returns (R, s).
//
// TODO #308 added this so HerraduraCli's `sign --algo hpks` calls a named
// suite operation instead of transcribing the signer -- and its nonce draw --
// inline.  e is not returned: the CLI recomputes it for the signature PEM,
// which is the shape the Java port has always used.
func HpksSign(msg, priv *BitArray) (*BitArray, *BitArray) {
	n := priv.Size()
	k := NewRandBitArray(n)
	R := GfPow(GfGenBA(n), k)
	e := FscxRevolve(R, msg, n/4)
	// s = (k - priv*e) mod ord(g) (TODO #423; was mod 2^n - 1)
	s := k.SubModOrd(priv.MulModOrd(e))
	return R, NewBitArray(n, new(big.Int).Mod(s.BigInt(), GfGenOrder(n)))
}

// HpksNlSign is the NL counterpart of HpksSign: the challenge hash is
// HpksNlChallenge (NlFscxRevolveV1 until v11.x, TODO #348) in place of FscxRevolve, and the Schnorr arithmetic is
// identical (TODO #308).
func HpksNlSign(msg, priv *BitArray) (*BitArray, *BitArray) {
	n := priv.Size()
	k := NewRandBitArray(n)
	R := GfPow(GfGenBA(n), k)
	e := HpksNlChallenge(R, msg)
	// s = (k - priv*e) mod (2^n - 1).  Written out rather than shared with
	// HpksSign through a helper: a suite-internal Go-only function is exactly
	// what the internal-surface census refuses, and the other three ports
	// write this line out too.  Reduced below ord(g) (TODO #423).
	s := k.SubModOrd(priv.MulModOrd(e))
	return R, NewBitArray(n, new(big.Int).Mod(s.BigInt(), GfGenOrder(n)))
}

// HpksVerify verifies an HPKS Schnorr signature (R, s) on msg under pub,
// rejecting a degenerate pub before evaluating the raw Schnorr equation
// (pub=1 would make pub^e == 1 for any e, letting an attacker-chosen
// (s, R=g^s) pair verify trivially against any message).
func HpksVerify(msg, pub, R, s *BitArray) bool {
	if !GfPubIsValid(pub) {
		return false
	}
	n := pub.Size()
	if s.BigInt().Cmp(GfGenOrder(n)) >= 0 { // TODO #423: s + ord(g) is the same g^s
		return false
	}
	e := FscxRevolve(R, msg, n/4)
	lhs := GfMul(GfPow(GfGenBA(n), s), GfPow(pub, e))
	return lhs.Equal(R)
}

// HpkeEncrypt performs HPKE (El Gamal + FscxRevolve) encryption of pt under
// the recipient's public key pub, rejecting a degenerate pub rather than
// silently producing ciphertext whose encKey = pub^r would be a constant
// independent of r. Returns (R, ct, ok).
func HpkeEncrypt(pt, pub *BitArray) (*BitArray, *BitArray, bool) {
	if !GfPubIsValid(pub) {
		return nil, nil, false
	}
	n := pub.Size()
	r := NewRandBitArray(n)
	R := GfPow(GfGenBA(n), r)
	encKey := GfPow(pub, r)
	ct := FscxRevolve(pt, encKey, n/4)
	return R, ct, true
}

// HpkeDecrypt performs HPKE decryption of ct using the ephemeral R and the
// recipient's private key priv, rejecting a degenerate R rather than
// deriving a decKey = R^priv that is a constant independent of priv.
func HpkeDecrypt(ct, R, priv *BitArray) (*BitArray, bool) {
	if !GfPubIsValid(R) {
		return nil, false
	}
	n := priv.Size()
	decKey := GfPow(R, priv)
	pt := FscxRevolve(ct, decKey, 3*n/4)
	return pt, true
}


// ---------------------------------------------------------------------------
// NL-FSCX primitives (v1.5.0 — non-linear)
// ---------------------------------------------------------------------------

var mInvCache sync.Map // map[int][]int

func computeMInvRotations(n int) []int {
	unit := NewFromUint(1, n)
	zero := NewZero(n)
	v := FscxRevolve(unit, zero, n/2-1)
	// M^(n/2-1) is M^-1 only where ord(M) divides n/2, i.e. at powers of two;
	// at n = 224 it is not, and at n divisible by 3 M has no inverse at all.
	// Check M(v) = 1 instead of assuming it (TODO #356).
	if !FscxRevolve(v, zero, 1).Equal(unit) {
		panic(fmt.Sprintf("NL-FSCX v2: M = I + ROL + ROR has no inverse of the "+
			"form M^(n/2-1) at n = %d (powers of two only)", n))
	}
	var rotations []int
	for k := 0; k < n; k++ {
		if v.Bit(k) == 1 {
			rotations = append(rotations, k)
		}
	}
	return rotations
}

// MInv applies M^{-1}(X) via a precomputed rotation table (cached per bit-size).
func MInv(x *BitArray) *BitArray {
	n := x.Size()
	val, ok := mInvCache.Load(n)
	if !ok {
		rotations := computeMInvRotations(n)
		val, _ = mInvCache.LoadOrStore(n, rotations)
	}
	rotations := val.([]int)
	result := NewZero(n)
	for _, k := range rotations {
		result = result.Xor(x.RotateLeft(k))
	}
	return result
}

// NlFscxV1 computes Fscx(A,B) XOR ROL((A+B) mod 2^n, n/4).
// Injects integer-carry non-linearity. NOT bijective in A.
func NlFscxV1(a, b *BitArray) *BitArray {
	n := a.Size()
	mix := a.AddMod2n(b)
	return Fscx(a, b).Xor(mix.RotateLeft(n / 4))
}

// NlFscxRevolveV1 iterates NlFscxV1 steps times (B held constant).
func NlFscxRevolveV1(a, b *BitArray, steps int) *BitArray {
	result := a.Copy()
	for i := 0; i < steps; i++ {
		result = NlFscxV1(result, b)
	}
	return result
}

func nlFscxDeltaV2(b *BitArray) *BitArray {
	n := b.Size()
	// delta(B) = B * ((B + 1) >> 1) mod 2^n, then ROL by n/4.  (B+1)>>1 is a
	// NUMERIC shift, so the top bit vacated by the add is zero and the whole
	// expression stays inside the width.
	half := b.AddUint(1).Shr(1)
	return b.MulMod2n(half).RotateLeft(n / 4)
}

// NlV2KeyIsValid refuses NL-FSCX v2 keys whose delta(B) has a short arc
// (TODO #354, v14.0.0):
//
//	valid  <=>  arc(delta(B)) > n/4
//
// arc(d) is the shortest cyclic window holding every set bit of d.  The screen
// contains the affine class TODO #168 refused until v14.0.0: delta(B) in
// {0, 2^(n-1)} has arc 0 or 1, and for exactly those keys
//
//	pi_B(A) = (Fscx(A,B) + delta(B)) mod 2^n
//
// is GF(2)-affine (adding c is XOR iff c == 0 or c == 2^(n-1)), so HSKE-NL-A2 /
// HPKE-NL collapse to a map a handful of known plaintexts recover.
//
// The wider cut is the weak class TODO #257 measured: keys whose delta has its
// set bits in a short cyclic arc fail the per-round bar about half the time at
// n = 19-23, longer arcs 0-3% (SecurityProofs-10.md 11.63, 11.78-11.81).  A
// uniformly drawn key has arc <= n/4 with probability about 2^-(3n/8), 2^-96 at
// n = 256, so the screen never refuses a generated key in practice; what it
// refuses is a key chosen by hand (a SESSION KEY PEM or a hex key, which anyone
// can write), e.g. B = 1 (delta = 2^64, arc 1) or B = 2^95 (delta = 2^253).
//
// SCOPE.  Long-arc weak keys remain (11.81.1: 0-2.4% of keys at n = 19-23 fail
// with long arcs), and so do keys with tz(delta) >= 4 whose arc is long (the
// zero-weight 3-round trails of SecurityProofs-7.md 11.28.3: a random key loses
// at most 3 rounds with probability 1/16).  Neither has a cheap signature.
//
// See SecurityProofs-7.md 11.19.2 and 11.28, SecurityProofs-10.md 11.81
// (TODO #159, #168, #253, #354).
func NlV2KeyIsValid(b *BitArray) bool {
	return nlV2DeltaArc(nlFscxDeltaV2(b)) > b.Size()/4
}

// nlV2DeltaArc returns n - (longest cyclic run of zero bits in d); 0 for d = 0
// (TODO #354).
func nlV2DeltaArc(d *BitArray) int {
	n, f := d.Size(), -1
	for i := 0; i < n; i++ {
		if d.Bit(i) == 1 {
			f = i
			break
		}
	}
	if f < 0 {
		return 0
	}
	run, best := 0, 0
	for i := 1; i <= n; i++ { // walk once round the ring from a set bit
		if d.Bit((f+i)%n) == 1 {
			run = 0
		} else if run++; run > best {
			best = run
		}
	}
	return n - best
}

// NlFscxV2 computes (Fscx(A,B) + delta(B)) mod 2^n.
// Bijective in A; exact inverse via NlFscxV2Inv.
func NlFscxV2(a, b *BitArray) *BitArray {
	delta := nlFscxDeltaV2(b)
	return Fscx(a, b).AddMod2n(delta)
}

// NlFscxV2Inv inverts one NlFscxV2 step: A = B XOR M^{-1}((Y - delta(B)) mod 2^n).
func NlFscxV2Inv(y, b *BitArray) *BitArray {
	delta := nlFscxDeltaV2(b)
	return b.Xor(MInv(y.SubMod2n(delta)))
}

// NlFscxRevolveV2 iterates NlFscxV2 steps times (B held constant).
// nlFscxV2RC XORs the 1-based round index into the state (TODO #245). Without a
// round constant every round is the identical map F_B and the cipher is
// F_B^steps -- the self-similarity SecurityProofs-7.md §11.25/§11.26 found
// against. An XOR constant leaves xdp+ exactly invariant, so TODO #214's trail
// bounds carry over verbatim. Wire-format breaking; see MIGRATING.md §9.
func nlFscxV2RC(st *BitArray, i int) *BitArray {
	return st.XorUint(uint64(i))
}

func NlFscxRevolveV2(a, b *BitArray, steps int) *BitArray {
	result := a.Copy()
	for i := 1; i <= steps; i++ {
		result = NlFscxV2(nlFscxV2RC(result, i), b)
	}
	return result
}

// NlFscxRevolveV2Inv inverts NlFscxRevolveV2; delta(B) is precomputed once.
func NlFscxRevolveV2Inv(y, b *BitArray, steps int) *BitArray {
	delta := nlFscxDeltaV2(b)
	result := y.Copy()
	for i := steps; i >= 1; i-- {
		result = nlFscxV2RC(b.Xor(MInv(result.SubMod2n(delta))), i) // undo the round constant
	}
	return result
}

// ---------------------------------------------------------------------------
// NL-FSCX v3 (TODO #255) — the v2 round followed by a Keccak-chi layer
// ---------------------------------------------------------------------------
//
// v3 is an ADDITION, not a replacement: v2 is untouched and every stored v2
// artifact keeps working. The round is
//
//	x -> chi( M(x ^ i ^ B) + delta(B) mod 2^n )
//
// i.e. exactly NlFscxV2 followed by chi over a partition of the state into
// short odd rows. chi is bijective on a row of odd length, so the layer is a
// bijection on the whole state and the round stays invertible.
//
// THE PARTITION at n=256 is 256 = 47*5 + 3*7, the 5-rows first, so the LSB is
// in a 5-row. V3Rows derives it, and the same rule at any other width.
//
// MINIMUM ROW LENGTH 5 IS A HARD CONSTRAINT, not a preference. Oddness alone is
// NOT sufficient and 3 is odd: a 3-bit row admits a correlation-1 one-round
// linear approximation — exhaustive over all 8 row-deltas and both carry-ins —
// which is a complete break at any round count. At L=5 the worst is 0.875 and
// at L=7 it is 0.71875, for every key at every width. V3Rows emits only 5s and
// 7s, so the constraint holds by construction. See SecurityProofs-7.md
// §11.33.4 and §11.34.2.
//
// ROUND COUNT: R3Value = 5n/8 = 160, DERIVED, not inherited from v2's 3n/4.
// chi gives the round an unconditional per-round differential trail floor of
// 4 - log2(5) = 1.6781 bits — the lowest active row of a pair always shares its
// carry-in, so it always pays the same-carry cost — and §11.30.1's criterion
// s_diff * r >= n then needs r >= 153. v2 has no such floor at all. See
// SecurityProofs-7.md §11.33, §11.34 and SecurityProofsCode/
// nl_fscx_v3_round_count.py, nl_fscx_v3_weak_keys.py.
//
// NO KEY CHECK. There is deliberately no NlV3KeyIsValid. v2's two weak classes
// are both artefacts of its round being linear-then-add-constant and both
// dissolve under chi: no key makes the v3 round affine, and v3 has no
// zero-weight round for any key. See §11.34.4 and §11.34.7.
//
// Ratings: DEMO-ONLY, exactly like v2.

// R3Value is NL-FSCX v3's round count at the suite's 256-bit width.
const R3Value = 5 * 256 / 8 // 160

// I3Value is the sponge round count for HSKE-NL-V3-Duplex (TODO #255).
// DERIVED, and the first duplex round count in this suite that is: the capacity
// is 128 bits, so 128 bits is the target, and chi's proven per-round floors put
// the requirement at r >= 128/1.6781 = 77 differential and r >= 64 linear.
// 5n/16 clears both and is exactly half of R3Value for a half-width target.
// Deliberately NOT hske-duplex's IValue = n/4 = 64, which was inherited rather
// than derived and which 1.6781 bits/round would leave at 107 bits.
// See SecurityProofs-8.md 11.34.8.
const I3Value = 5 * 256 / 16 // 80

// nlV3ISteps scales I3Value to a runtime width.  TODO #295: the duplex call
// site wrote the ratio out as `5*n/16` and I3Value was read by nothing, so the
// constant named a round count the code never consulted.  I3Value is the value
// at the 256-bit reference width; scaling by n/256 is the same number at 256
// and the same ratio elsewhere.
func nlV3ISteps(n int) int { return n * I3Value / 256 }

// V1ModeSteps is NL-FSCX v1's step count in its three n/4-round modes until
// v10.0.0: the HFSCX-256 compression function, HSKE-NL-A1's keystream and MAC
// key, and the WOTS chain step (TODO #347).  v1 costs at most 2 bits per round
// (an exact 1/4-per-round core, TODO #346), so n/4 = 64 rounds sat exactly at
// the 128-bit collision bar; 3n/4 puts the proven trail floor at 384, 3x that
// bar (SecurityProofs-10.md 11.70-11.72).
const V1ModeSteps = 3 * 256 / 4 // 192

// v1ModeSteps scales V1ModeSteps to a runtime width, as nlV3ISteps does.
func v1ModeSteps(n int) int { return n * V1ModeSteps / 256 }

// V3Rows returns the chi row partition for width n: 5-bit rows followed by
// 7-bit rows, the unique such partition with the fewest 7-rows. Both lengths
// are odd and >= 5, so the minimum-row-5 constraint holds by construction.
// At n = 256 this is 47 fives then 3 sevens.
//
// Panics if n admits no such partition (n < 5, or n in {6, 8, 9, 11, 13}); the
// deployed widths all do.
func V3Rows(n int) []int {
	for k := 0; k*7 <= n; k++ {
		rest := n - 7*k
		if rest%5 == 0 {
			rows := make([]int, 0, rest/5+k)
			for i := 0; i < rest/5; i++ {
				rows = append(rows, 5)
			}
			for i := 0; i < k; i++ {
				rows = append(rows, 7)
			}
			return rows
		}
	}
	panic(fmt.Sprintf("NL-FSCX v3: width %d admits no all-odd row partition with every row >= 5", n))
}

// chiRow applies Keccak chi to one row of length L held in the low bits of v:
// out_i = b_i XOR ((NOT b_{i+1}) AND b_{i+2}), indices cyclic within the row.
func chiRow(v uint, L int) uint {
	var out uint
	for i := 0; i < L; i++ {
		bi := (v >> uint(i)) & 1
		b1 := (v >> uint((i+1)%L)) & 1
		b2 := (v >> uint((i+2)%L)) & 1
		out |= (bi ^ ((1 - b1) & b2)) << uint(i)
	}
	return out
}

// chiRowInvTable inverts chi on a row of length L by table. L is 5 or 7, so the
// table is 32 or 128 entries; building it also asserts that chi is a bijection
// there, which is the property the whole layer rests on.
func chiRowInvTable(L int) []uint {
	n := uint(1) << uint(L)
	inv := make([]uint, n)
	seen := make([]bool, n)
	for x := uint(0); x < n; x++ {
		y := chiRow(x, L)
		if seen[y] {
			panic(fmt.Sprintf("NL-FSCX v3: chi is not a bijection on a %d-bit row", L))
		}
		seen[y] = true
		inv[y] = x
	}
	return inv
}

var chiInv5 = chiRowInvTable(5)
var chiInv7 = chiRowInvTable(7)

// NlChiV3 applies the chi layer to a BitArray, row by row.
func NlChiV3(x *BitArray) *BitArray {
	rows := V3Rows(x.Size())
	out := NewZero(x.Size())
	off := 0
	for _, L := range rows {
		var v uint
		for j := 0; j < L; j++ {
			v |= uint(x.Bit(off+j)) << uint(j)
		}
		u := chiRow(v, L)
		for j := 0; j < L; j++ {
			out.SetBit(off+j, int((u>>uint(j))&1))
		}
		off += L
	}
	return out
}

// NlChiV3Inv inverts the chi layer.
func NlChiV3Inv(y *BitArray) *BitArray {
	rows := V3Rows(y.Size())
	out := NewZero(y.Size())
	off := 0
	for _, L := range rows {
		var v uint
		for j := 0; j < L; j++ {
			v |= uint(y.Bit(off+j)) << uint(j)
		}
		var u uint
		switch L {
		case 5:
			u = chiInv5[v]
		case 7:
			u = chiInv7[v]
		default:
			u = chiRowInvTable(L)[v]
		}
		for j := 0; j < L; j++ {
			out.SetBit(off+j, int((u>>uint(j))&1))
		}
		off += L
	}
	return out
}

// NlFscxV3 computes chi(NlFscxV2(A, B)). Bijective in A.
func NlFscxV3(a, b *BitArray) *BitArray { return NlChiV3(NlFscxV2(a, b)) }

// NlFscxV3Inv inverts one NlFscxV3 step.
func NlFscxV3Inv(y, b *BitArray) *BitArray { return NlFscxV2Inv(NlChiV3Inv(y), b) }

// NlFscxRevolveV3 iterates NlFscxV3 steps times (B held constant). The round
// constant is v2's, unchanged: an XOR constant leaves xdp+ exactly invariant
// (TODO #245), and chi does not interact with that argument.
func NlFscxRevolveV3(a, b *BitArray, steps int) *BitArray {
	result := a.Copy()
	for i := 1; i <= steps; i++ {
		result = NlFscxV3(nlFscxV2RC(result, i), b)
	}
	return result
}

// NlFscxRevolveV3Inv inverts NlFscxRevolveV3.
func NlFscxRevolveV3Inv(y, b *BitArray, steps int) *BitArray {
	result := y.Copy()
	for i := steps; i >= 1; i-- {
		result = nlFscxV2RC(NlFscxV3Inv(result, b), i) // undo the round constant
	}
	return result
}

// ---------------------------------------------------------------------------
// HFSCX-256: Merkle-Damgård hash on NL-FSCX v1 with Matyas-Meyer-Oseas compression
// (v11.0.0, TODO #351; Davies-Meyer from v1.9.0 to v10.x)
// ---------------------------------------------------------------------------

// Hfscx256IV is the 32-byte domain separation constant (ASCII + zero padding).
var Hfscx256IV = [32]byte{
	'H', 'F', 'S', 'C', 'X', '-', '2', '5', '6', '/',
	'H', 'E', 'R', 'R', 'A', 'D', 'U', 'R', 'A', '-',
	'S', 'U', 'I', 'T', 'E', 0, 0, 0, 0, 0, 0, 0,
}

// RnlKdfDC is the 256-bit NUMS constant XOR'd into the KDF seed after ROL(K, n/8).
// Derived from SHA-256 initial hash values H0..H7 (big-endian 32-bit words).
// Prevents KDF degeneracy when K has a rotational period dividing n/8 (TODO #38, v1.8.0).
var RnlKdfDC = [32]byte{
	0x6A, 0x09, 0xE6, 0x67, 0xBB, 0x67, 0xAE, 0x85,
	0x3C, 0x6E, 0xF3, 0x72, 0xA5, 0x4F, 0xF5, 0x3A,
	0x51, 0x0E, 0x52, 0x7F, 0x9B, 0x05, 0x68, 0x8C,
	0x1F, 0x83, 0xD9, 0xAB, 0x5B, 0xE0, 0xCD, 0x19,
}

// RnlKdfSeed returns ROL(k, n/8) XOR truncate(RnlKdfDC, n) for the given n-bit
// key.  Use this instead of k.RotateLeft(n/8) wherever an HKEX-RNL KDF or
// HSKE-NL-A1 seed is required (TODO #38, v1.8.0).
//
// THIS IS TODO #313's SITE, and pass 3 is where Go stops being the outlier.
// The truncation is BITARRAY.md §4.4's — the HIGH bits, the big-endian PREFIX,
// so the constant's FIRST n/8 octets.  This port took RnlKdfDC[32-n/8:], the
// LOW octets, which is the rule #313 measured rather than read and which
// BITARRAY.md §4.4 settles against.  At n = 256 the truncation is the identity,
// so nothing the suite ships moves; below 256 this is the convergence, and it
// is reachable only once TODO #313's refusal is relaxed at pass 6.
func RnlKdfSeed(k *BitArray) *BitArray {
	n := k.Size()
	dc, err := TryFromBytes(RnlKdfDC[:], 256)
	baFail(err)
	return k.RotateLeft(n / 8).Xor(dc.Truncate(n))
}

// Hfscx256 computes the HFSCX-256 hash of data (Matyas-Meyer-Oseas compression).
// Compression: C(s,m) = F_s^{192}(m) ⊕ m, i.e. NlFscxRevolveV1(m, s, V1ModeSteps) ⊕ m
// (TODO #351).  The chaining value is v1's B input, so the message cannot choose
// it: under Davies-Meyer (until v11.0.0) a zero block made B = 0, where v1 is
// constant past n/2 rounds, and H(b || 0^32) = H(0^32 || b) (SecurityProofs-10.md §11.75).
// iv==nil uses the standard domain IV (bare hash).
// A non-nil iv (32 bytes, caller sets iv = key XOR Hfscx256IV[:]) selects the keyed-MAC variant.
func Hfscx256(data []byte, iv []byte) []byte {
	init_ := Hfscx256IV[:]
	if iv != nil {
		init_ = iv
	}

	if len(init_) < 32 {
		baFail(baErr(BaEMixedWidth, "hfscx256 iv")) // NewFromBytes panicked here too
	}

	// ISO 7816-4 padding: data || 0x80 || zeros to 32-byte boundary
	padded := make([]byte, len(data)+1)
	copy(padded, data)
	padded[len(data)] = 0x80
	if rem := len(padded) % 32; rem != 0 {
		padded = append(padded, make([]byte, 32-rem)...)
	}

	// MD-strengthening: 32-byte length block = init XOR (0...0 || bit_len_be64).
	// XORing init into the length block binds the key and prevents fixed-point collapse.
	lb := make([]byte, 32)
	copy(lb, init_)
	bitLen := uint64(len(data)) * 8
	var bitLenBuf [8]byte
	binary.BigEndian.PutUint64(bitLenBuf[:], bitLen)
	for i, b := range bitLenBuf {
		lb[24+i] ^= b
	}
	padded = append(padded, lb...)

	// Chain each 32-byte block: C(s,m) = F_s^{192}(m) ⊕ m (Matyas-Meyer-Oseas,
	// TODO #351): the block is v1's A, the chaining value its B.
	// TODO #369: the chaining runs on four uint64 words (hfscx256Compress)
	// rather than through BitArray, which allocated on every Xor and rotate --
	// HFSCX-256 was 90% of an HCRED proof's time.  Bit-exact with
	// NlFscxRevolveV1(block, state, V1ModeSteps).Xor(block); the HFSCX-256
	// KAT vectors and tests/cli/test_digest_matrix.sh hold it to the other ports.
	st := u256FromBytes(init_)
	for off := 0; off < len(padded); off += 32 {
		st = hfscx256Compress(st, u256FromBytes(padded[off:off+32]))
	}
	return st.bytes()
}

// u256 is a 256-bit value as four big-endian words: w[0] holds the most
// significant 64 bits, matching BitArray's big-endian byte order.
type u256 [4]uint64

func u256FromBytes(b []byte) u256 {
	return u256{binary.BigEndian.Uint64(b[0:]), binary.BigEndian.Uint64(b[8:]),
		binary.BigEndian.Uint64(b[16:]), binary.BigEndian.Uint64(b[24:])}
}

func (x u256) bytes() []byte {
	out := make([]byte, 32)
	for i := 0; i < 4; i++ {
		binary.BigEndian.PutUint64(out[8*i:], x[i])
	}
	return out
}

// hfscx256Compress is one MMO step, F_s^{V1ModeSteps}(m) xor m, with v1's
// A = m and B = s: NlFscxV1(a, b) = Fscx(a, b) xor ROL(a + b mod 2^256, 64).
func hfscx256Compress(s, m u256) u256 {
	a := m
	for step := 0; step < V1ModeSteps; step++ {
		var f, sum u256
		var carry uint64
		for i := 3; i >= 0; i-- {
			sum[i], carry = bits.Add64(a[i], s[i], carry)
		}
		for i := 0; i < 4; i++ {
			nx, pv := (i+1)&3, (i+3)&3
			rolA := a[i]<<1 | a[nx]>>63
			rolB := s[i]<<1 | s[nx]>>63
			rorA := a[i]>>1 | a[pv]<<63
			rorB := s[i]>>1 | s[pv]<<63
			f[i] = a[i] ^ s[i] ^ rolA ^ rolB ^ rorA ^ rorB
		}
		for i := 0; i < 4; i++ {
			a[i] = f[i] ^ sum[(i+1)&3] // ROL by 64 = one word
		}
	}
	for i := 0; i < 4; i++ {
		a[i] ^= m[i]
	}
	return a
}

// Hfscx256DS is the domain-separated variant of Hfscx256 (HFSCX-256-DS).
// It prepends a 1-byte domain tag before hashing.
// ds=0x01 for generic digest, 0x02 for sign pre-hash, 0x03 for AEAD-MAC.
// Wire-format option (§11.9.7 future hardening, TODO #93).
func Hfscx256DS(ds byte, data []byte, iv []byte) []byte {
	buf := make([]byte, 1+len(data))
	buf[0] = ds
	copy(buf[1:], data)
	return Hfscx256(buf, iv)
}

// Hfscx256DS tags for the two sites TODO #348's second pass moved onto the
// hash (v12.0.0).  0x01-0x03, 0x05, 0x06, 0x10-0x12, 0x20 and 0x21 are taken.
const (
	hpksNlDsChallenge = 0x30 // HPKS-NL / HPKS-T Schnorr challenge
	hpkstDsNonceCoeff = 0x34 // HPKS-T MuSig2 nonce coefficient b (TODO #466)
	sternDsHash       = 0x31 // Stern-F chain hash (one ds byte follows)
)

// HpksNlChallenge is the HPKS-NL / HPKS-T Schnorr challenge (TODO #348,
// v12.0.0): e = HFSCX-256-DS(0x30, R || msg), truncated to R's width (its high
// bits).  Until v11.x it was NlFscxRevolveV1(R, msg, n/4), which put the
// signer's msg in v1's B; for B in {0, 2^(n-1)} v1's round is affine with a
// nilpotent linear part, so at >= n/2 rounds e would not depend on R
// (SecurityProofs-10.md §11.75).
func HpksNlChallenge(R, msg *BitArray) *BitArray {
	n := R.Size()
	if msg.Size() != n {
		panic(fmt.Sprintf("HpksNlChallenge: E_MIXED_WIDTH (%d vs %d)", n, msg.Size()))
	}
	buf := append(append([]byte{}, R.Bytes()...), msg.Bytes()...)
	digest := Hfscx256DS(hpksNlDsChallenge, buf, nil)
	return NewFromBytes(digest[:n/8], 0, n)
}

// HpkstNonceCoeff is HPKS-T's MuSig2 nonce coefficient (TODO #466, v24.0.0):
// b = HFSCX-256-DS(0x34, C_agg || R1 || R2 || msg), truncated to the width (its
// high bits).  The session nonce is R = R1 * R2^b and signer j answers with
// k_j1 + b*k_j2; because b hashes every signer's two commitments, a co-signer
// who commits last cannot fix an honest signer's effective nonce, which the
// concurrent-session ROS attack on one-nonce two-round Schnorr needs.
func HpkstNonceCoeff(cAgg, R1, R2, msg *BitArray) *BitArray {
	n := cAgg.Size()
	for _, v := range []*BitArray{R1, R2, msg} {
		if v.Size() != n {
			panic(fmt.Sprintf("HpkstNonceCoeff: E_MIXED_WIDTH (%d vs %d)", n, v.Size()))
		}
	}
	var buf []byte
	for _, v := range []*BitArray{cAgg, R1, R2, msg} {
		buf = append(buf, v.Bytes()...)
	}
	digest := Hfscx256DS(hpkstDsNonceCoeff, buf, nil)
	return NewFromBytes(digest[:n/8], 0, n)
}

// HmacHfscx256 is the HMAC-HFSCX-256-DM construction (§11.9.6).
// Recommended for cross-protocol key reuse.
// HMAC(K, D) = HFSCX-256((K^opad) || HFSCX-256((K^ipad) || D))
// ipad = 0x36 repeated, opad = 0x5C repeated, key must be 32 bytes.
func HmacHfscx256(key, data []byte) []byte {
	if len(key) != 32 {
		panic("HmacHfscx256: key must be 32 bytes")
	}
	ipadKey := make([]byte, 32)
	opadKey := make([]byte, 32)
	for i := range key {
		ipadKey[i] = key[i] ^ 0x36
		opadKey[i] = key[i] ^ 0x5C
	}
	inner := Hfscx256(append(ipadKey, data...), nil)
	return Hfscx256(append(opadKey, inner...), nil)
}

// ---------------------------------------------------------------------------
// HSKE-NL-A1 CTR-mode streaming helpers
// ---------------------------------------------------------------------------

// HskeNla1KsBlock returns the 32-byte keystream block for counter i.
// Caller must set: base = K XOR nonce; seed = rnlKdfSeed(base)  [ROL(base,n/8) XOR DC].
func HskeNla1KsBlock(seed, base *BitArray, i uint32) *BitArray {
	baseI := base.XorUint(uint64(i))
	return NlFscxRevolveV1(seed, baseI, V1ModeSteps)
}

// HskeNla1MacKey returns the MAC key (domain-separated from encryption).
// mac_key = NlFscxRevolveV1(ROL(seed, 64), base, V1ModeSteps)
func HskeNla1MacKey(seed, base *BitArray) *BitArray {
	seed2 := seed.RotateLeft(64) // ROL(seed, n/4)
	return NlFscxRevolveV1(seed2, base, V1ModeSteps)
}

// ---------------------------------------------------------------------------
// HSKE-NL-AEAD: authenticated encryption with associated data (TODO #95)
//
// Encrypt-then-MAC over the HSKE-NL-A1 CTR keystream:
//   base = K XOR nonce; seed = RnlKdfSeed(base)
//   ct   = pt XOR ks   (HskeNla1KsBlock, truncated to len(pt))
//   tag  = HFSCX-256-MAC(mac_key XOR IV,
//              DS || nonce || ad_len_be8 || ad || ct_len_be8 || ct)
// Key-committing: the tag binds mac_key (hence K and nonce) through the keyed
// HFSCX-256-DM.  The DS prefix domain-separates the tag from the .hkx file
// MAC, which shares the mac_key schedule.  Decryption is verify-then-decrypt
// with a constant-time tag comparison.  Never reuse a (key, nonce) pair.
// ---------------------------------------------------------------------------

const hskeNlAeadDS = "HSKE-NL-AEAD-v1"

func hskeNlAeadXorKs(seed, base *BitArray, in []byte) []byte {
	out := make([]byte, len(in))
	for off, i := 0, uint32(0); off < len(in); off, i = off+32, i+1 {
		ks := HskeNla1KsBlock(seed, base, i).Bytes()
		end := off + 32
		if end > len(in) {
			end = len(in)
		}
		for j := off; j < end; j++ {
			out[j] = in[j] ^ ks[j-off]
		}
	}
	return out
}

func hskeNlAeadTag(macKey, nonce *BitArray, ad, ct []byte) []byte {
	macIV := macKey.Bytes()
	for i := range macIV {
		macIV[i] ^= Hfscx256IV[i]
	}
	buf := make([]byte, 0, len(hskeNlAeadDS)+32+8+len(ad)+8+len(ct))
	buf = append(buf, hskeNlAeadDS...)
	buf = append(buf, nonce.Bytes()...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(ad)))
	buf = append(buf, ad...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(ct)))
	buf = append(buf, ct...)
	return Hfscx256(buf, macIV)
}

// HskeNlA1Encrypt is HSKE-NL-A1's plain (unauthenticated) counter mode:
//
//	base = K XOR nonce;  seed = RnlKdfSeed(base)
//	ks   = NlFscxRevolveV1(seed, base, 3n/4);  E = P XOR ks
//
// Java's HerraduraNl.hskeNlA1Encrypt has always been a suite function; C, Go
// and Python transcribed it in their CLIs (enc AND dec) until TODO #312, while
// calling the suite for its AEAD sibling in the same branch of the same
// command.  Argument order and the its-own-inverse decrypt follow Java.
//
// WIDTH: this port's rule was the LOW n bits of the domain constant where
// Python takes the HIGH n bits (TODO #313).  TODO #314 pass 3 converges it on
// BITARRAY.md §4.4's HIGH bits inside RnlKdfSeed, so this function did not have
// to change and the divergence has exactly one site.  At n = 256, where every
// port agrees and every test runs, all four remain byte-identical.
func HskeNlA1Encrypt(pt, key, nonce *BitArray) *BitArray {
	n := key.Size()
	base := key.Xor(nonce)
	ks := NlFscxRevolveV1(RnlKdfSeed(base), base, v1ModeSteps(n))
	return pt.Xor(ks)
}

// HskeNlA1Decrypt is the inverse of HskeNlA1Encrypt — a XOR keystream is its
// own inverse.
func HskeNlA1Decrypt(ct, key, nonce *BitArray) *BitArray {
	return HskeNlA1Encrypt(ct, key, nonce)
}

// HskeNlAeadEncrypt AEAD-encrypts pt under (key, nonce) with associated data
// ad.  Returns (ct, tag): ct is len(pt) bytes, tag is 32 bytes.  The caller
// supplies a fresh random 256-bit nonce (e.g. NewRandBitArray(256)).
func HskeNlAeadEncrypt(key, nonce *BitArray, ad, pt []byte) ([]byte, []byte) {
	base := key.Xor(nonce)
	seed := RnlKdfSeed(base)
	ct := hskeNlAeadXorKs(seed, base, pt)
	tag := hskeNlAeadTag(HskeNla1MacKey(seed, base), nonce, ad, ct)
	return ct, tag
}

// HskeNlAeadDecrypt verifies then decrypts.  Returns (pt, true) on success or
// (nil, false) if the tag does not authenticate (ct, ad) under (key, nonce).
// The tag comparison is constant-time.
func HskeNlAeadDecrypt(key, nonce *BitArray, ad, ct, tag []byte) ([]byte, bool) {
	base := key.Xor(nonce)
	seed := RnlKdfSeed(base)
	expected := hskeNlAeadTag(HskeNla1MacKey(seed, base), nonce, ad, ct)
	if subtle.ConstantTimeCompare(tag, expected) != 1 {
		return nil, false
	}
	return hskeNlAeadXorKs(seed, base, ct), true
}

// ---------------------------------------------------------------------------
// HSKE-NL-A3-AEAD: integrity for HSKE-NL-A3 (TODO #430)
//
// Encrypt-then-MAC over a counter keystream from the NL-FSCX v3 permutation
// (HSKE-NL-A3's block function), 256-bit keys only:
//
//	K_enc = HFSCX-256-DS(0x33, 0x01 || K)
//	K_mac = HFSCX-256-DS(0x33, 0x02 || K)
//	ks_i  = NlFscxRevolveV3(nonce XOR i, K_enc, R3Value)
//	ct    = pt XOR ks   (truncated to len(pt))
//	tag   = HMAC-HFSCX-256(K_mac, DS || nonce || len(ad)_be8 || ad || len(ct)_be8 || ct)
//
// DS = "HSKE-NL-A3-AEAD-v1" differs from HSKE-NL-AEAD's and the subkeys are
// hash outputs, so an A1 --aead tag never verifies here.  Never reuse a
// (key, nonce) pair: a repeat is a two-time pad.
// ---------------------------------------------------------------------------

const hskeNla3AeadDS = "HSKE-NL-A3-AEAD-v1"

// A3AeadSubkeyDS is the HFSCX-256-DS byte of the two A3-AEAD subkeys.
const A3AeadSubkeyDS = 0x33

func hskeNla3AeadSubkeys(key, nonce *BitArray) (*BitArray, []byte) {
	if key.Size() != 256 {
		baFail(baErr(BaEWidth, "hske_nla3_aead: key"))
	}
	if nonce.Size() != 256 {
		baFail(baErr(BaEWidth, "hske_nla3_aead: nonce"))
	}
	buf := append([]byte{0x01}, key.Bytes()...)
	kEnc := NewFromBytes(Hfscx256DS(A3AeadSubkeyDS, buf, nil), 0, 256)
	buf[0] = 0x02
	kMac := Hfscx256DS(A3AeadSubkeyDS, buf, nil)
	return kEnc, kMac
}

func hskeNla3AeadXorKs(kEnc, nonce *BitArray, in []byte) []byte {
	out := make([]byte, len(in))
	for off, i := 0, uint32(0); off < len(in); off, i = off+32, i+1 {
		ks := NlFscxRevolveV3(nonce.XorUint(uint64(i)), kEnc, R3Value).Bytes()
		end := off + 32
		if end > len(in) {
			end = len(in)
		}
		for j := off; j < end; j++ {
			out[j] = in[j] ^ ks[j-off]
		}
	}
	return out
}

func hskeNla3AeadTag(kMac []byte, nonce *BitArray, ad, ct []byte) []byte {
	buf := make([]byte, 0, len(hskeNla3AeadDS)+32+8+len(ad)+8+len(ct))
	buf = append(buf, hskeNla3AeadDS...)
	buf = append(buf, nonce.Bytes()...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(ad)))
	buf = append(buf, ad...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(ct)))
	buf = append(buf, ct...)
	return HmacHfscx256(kMac, buf)
}

// HskeNla3AeadEncrypt is HSKE-NL-A3-AEAD (TODO #430).  Returns (ct, tag): ct
// is len(pt) bytes, tag is 32 bytes.  The caller supplies a fresh random
// 256-bit nonce (e.g. NewRandBitArray(256)).
func HskeNla3AeadEncrypt(key, nonce *BitArray, ad, pt []byte) ([]byte, []byte) {
	kEnc, kMac := hskeNla3AeadSubkeys(key, nonce)
	ct := hskeNla3AeadXorKs(kEnc, nonce, pt)
	return ct, hskeNla3AeadTag(kMac, nonce, ad, ct)
}

// HskeNla3AeadDecrypt verifies then decrypts.  Returns (pt, true) on success
// or (nil, false) if the tag does not authenticate (ct, ad) under (key,
// nonce).  The tag comparison is constant-time.
func HskeNla3AeadDecrypt(key, nonce *BitArray, ad, ct, tag []byte) ([]byte, bool) {
	kEnc, kMac := hskeNla3AeadSubkeys(key, nonce)
	expected := hskeNla3AeadTag(kMac, nonce, ad, ct)
	if subtle.ConstantTimeCompare(tag, expected) != 1 {
		return nil, false
	}
	return hskeNla3AeadXorKs(kEnc, nonce, ct), true
}

// ---------------------------------------------------------------------------
// HSKE-NL-V2-Duplex: MonkeyDuplex-style single-pass AEAD (TODO #95 Option 2)
//
// Sponge permutation: NlFscxRevolveV2(state, tweak, I_VALUE)
// State: 256 bits; rate = 16 bytes (first half); capacity = 16 bytes (second half).
// tweak = Hfscx256("NL-V2-DUPLEX-TWEAK" || key || nonce) — fixed per session.
//
// RESEARCH CONSTRUCTION — not for production use without further cryptanalysis.
// Security relies on bijectivity of NlFscxRevolveV2 (proven) and the
// branch-number analysis Bn(M^k)>=36 at n=64 (SecurityProofs-2.md §3.4).
// The differential/linear profile of nl_fscx_v2 as a standalone sponge
// permutation has not yet been rigorously analysed (see TODO #95/#99).
// ---------------------------------------------------------------------------

const v2dplexRate = 16

var (
	v2dplexDSInit  = []byte("NL-V2-DUPLEX-INIT")
	v2dplexDSTweak = []byte("NL-V2-DUPLEX-TWEAK")
	v2dplexDSTag   = []byte("NL-V2-DUPLEX-TAG")

	// HSKE-NL-V3-Duplex (TODO #255): the same construction over the v3
	// permutation at I3Value, with its own domain-separation strings, so a v2
	// and a v3 session under the same (key, nonce) share no state, tweak or
	// tag input.
	v3dplexDSInit  = []byte("NL-V3-DUPLEX-INIT")
	v3dplexDSTweak = []byte("NL-V3-DUPLEX-TWEAK")
	v3dplexDSTag   = []byte("NL-V3-DUPLEX-TAG")
)

func v2dplexPerm(state []byte, tw *BitArray, v3 bool) []byte {
	n := tw.Size()
	sa := NewFromBytes(state, 0, n)
	var r *BitArray
	if v3 {
		r = NlFscxRevolveV3(sa, tw, nlV3ISteps(n))
	} else {
		r = NlFscxRevolveV2(sa, tw, n/4)
	}
	return r.Bytes()
}

func v2dplexInit(key, nonce *BitArray, v3 bool) ([]byte, *BitArray) {
	n := key.Size()
	keyb := key.Bytes()
	nb := nonce.Bytes()

	dsInit, dsTweak := v2dplexDSInit, v2dplexDSTweak
	if v3 {
		dsInit, dsTweak = v3dplexDSInit, v3dplexDSTweak
	}
	stateSrc := append(append(append([]byte{}, dsInit...), keyb...), nb...)
	state := Hfscx256(stateSrc, nil)

	tweakSrc := append(append(append([]byte{}, dsTweak...), keyb...), nb...)
	tweakB := Hfscx256(tweakSrc, nil)
	tw := NewBitArray(n, new(big.Int).SetBytes(tweakB))

	state = v2dplexPerm(state, tw, v3)
	state = v2dplexPerm(state, tw, v3)
	return state, tw
}

func v2dplexAbsorbAD(state []byte, tw *BitArray, ad []byte, v3 bool) []byte {
	R := v2dplexRate
	lenEnc := make([]byte, 8)
	l := uint64(len(ad))
	for j := 7; j >= 0; j-- {
		lenEnc[j] = byte(l & 0xFF)
		l >>= 8
	}
	adPrefixed := append(append([]byte{}, lenEnc...), ad...)
	rem := len(adPrefixed) % R
	if rem != 0 {
		adPrefixed = append(adPrefixed, 0x80)
		adPrefixed = append(adPrefixed, make([]byte, R-1-rem)...)
	} else {
		adPrefixed = append(adPrefixed, 0x80)
		adPrefixed = append(adPrefixed, make([]byte, R-1)...)
	}
	for off := 0; off < len(adPrefixed); off += R {
		block := adPrefixed[off : off+R]
		for j := 0; j < R; j++ {
			state[j] ^= block[j]
		}
		state = v2dplexPerm(state, tw, v3)
	}
	state[R] ^= 0x01 // domain separator: end of AD
	state = v2dplexPerm(state, tw, v3)
	return state
}

func v2dplexEnc(state []byte, tw *BitArray, pt []byte, v3 bool) ([]byte, []byte) {
	R := v2dplexRate
	ct := make([]byte, 0, len(pt))
	if len(pt) == 0 {
		state = v2dplexPerm(state, tw, v3)
		return ct, state
	}
	for off := 0; off < len(pt); off += R {
		end := off + R
		if end > len(pt) {
			end = len(pt)
		}
		block := pt[off:end]
		L := len(block)
		for j := 0; j < L; j++ {
			ct = append(ct, state[j]^block[j])
		}
		for j := 0; j < L; j++ {
			state[j] ^= block[j]
		}
		if L < R {
			state[L] ^= 0x80
		}
		state = v2dplexPerm(state, tw, v3)
	}
	return ct, state
}

func v2dplexDec(state []byte, tw *BitArray, ct []byte, v3 bool) ([]byte, []byte) {
	R := v2dplexRate
	pt := make([]byte, 0, len(ct))
	if len(ct) == 0 {
		state = v2dplexPerm(state, tw, v3)
		return pt, state
	}
	for off := 0; off < len(ct); off += R {
		end := off + R
		if end > len(ct) {
			end = len(ct)
		}
		block := ct[off:end]
		L := len(block)
		ptBlock := make([]byte, L)
		for j := 0; j < L; j++ {
			ptBlock[j] = state[j] ^ block[j]
		}
		pt = append(pt, ptBlock...)
		for j := 0; j < L; j++ {
			state[j] ^= ptBlock[j]
		}
		if L < R {
			state[L] ^= 0x80
		}
		state = v2dplexPerm(state, tw, v3)
	}
	return pt, state
}

func v2dplexFinalizeTag(state []byte, tw *BitArray, v3 bool) []byte {
	state[v2dplexRate] ^= 0x02
	state = v2dplexPerm(state, tw, v3)
	dsTag := v2dplexDSTag
	if v3 {
		dsTag = v3dplexDSTag
	}
	return Hfscx256(append(append([]byte{}, state...), dsTag...), nil)
}

// HskeNlV2DuplexEncrypt AEAD-encrypts pt under (key, nonce) with associated
// data ad.  Returns (ct, tag): ct is len(pt) bytes, tag is 32 bytes.  Caller
// supplies a fresh random 256-bit nonce (e.g. NewRandBitArray(256)).
// RESEARCH CONSTRUCTION — not for production use.
func HskeNlV2DuplexEncrypt(key, nonce *BitArray, ad, pt []byte) ([]byte, []byte) {
	return dplexEncrypt(key, nonce, ad, pt, false)
}

// HskeNlV3DuplexEncrypt is HskeNlV2DuplexEncrypt over the NL-FSCX v3
// permutation at I3Value, with the v3 domain-separation strings (TODO #255).
// RESEARCH CONSTRUCTION — not for production use.
func HskeNlV3DuplexEncrypt(key, nonce *BitArray, ad, pt []byte) ([]byte, []byte) {
	return dplexEncrypt(key, nonce, ad, pt, true)
}

func dplexEncrypt(key, nonce *BitArray, ad, pt []byte, v3 bool) ([]byte, []byte) {
	state, tw := v2dplexInit(key, nonce, v3)
	state = v2dplexAbsorbAD(state, tw, ad, v3)
	ct, state := v2dplexEnc(state, tw, pt, v3)
	tag := v2dplexFinalizeTag(state, tw, v3)
	return ct, tag
}

// HskeNlV2DuplexDecrypt verifies then decrypts.  Returns (pt, true) on success
// or (nil, false) if the tag does not authenticate.  Tag comparison is
// constant-time.  RESEARCH CONSTRUCTION — not for production use.
func HskeNlV2DuplexDecrypt(key, nonce *BitArray, ad, ct, tag []byte) ([]byte, bool) {
	return dplexDecrypt(key, nonce, ad, ct, tag, false)
}

// HskeNlV3DuplexDecrypt verifies then decrypts an HSKE-NL-V3-Duplex message
// (TODO #255).  Returns (pt, true) on success or (nil, false) if the tag does
// not authenticate.  Tag comparison is constant-time.
func HskeNlV3DuplexDecrypt(key, nonce *BitArray, ad, ct, tag []byte) ([]byte, bool) {
	return dplexDecrypt(key, nonce, ad, ct, tag, true)
}

func dplexDecrypt(key, nonce *BitArray, ad, ct, tag []byte, v3 bool) ([]byte, bool) {
	state, tw := v2dplexInit(key, nonce, v3)
	state = v2dplexAbsorbAD(state, tw, ad, v3)
	pt, state := v2dplexDec(state, tw, ct, v3)
	expected := v2dplexFinalizeTag(state, tw, v3)
	if subtle.ConstantTimeCompare(tag, expected) != 1 {
		return nil, false
	}
	return pt, true
}

// ---------------------------------------------------------------------------
// HDRBG: forward-secure deterministic random bit generator (TODO #96)
//
// Fast-key-erasure pattern (Bernstein 2017) over the NL-FSCX v1 OWF:
//   state_0     = HFSCX-256("DRBG-INIT" || len(entropy)_be8 || entropy || pers)
//   output_i    = HFSCX-256(state_i || i_be8 || "DRBG-OUT")
//   state_{i+1} = NlFscxRevolveV1(state_i, DRBG_DOMAIN, n/4)
//   reseed      : state = HFSCX-256("DRBG-RESEED" || state || len_be8 || entropy)
//
// Backtracking resistance rests on the same OWF conjecture as the #78.C
// ratchet (Theorem 16, SecurityProofs-5 §11.8.3).  Go cannot guarantee
// erasure of big.Int internals; for hard erasure guarantees use the C
// implementation.  Collision risk of the non-bijective state walk:
// SecurityProofsCode/nl_fscx_v1_ratchet_collision.py.
//
// NON-GOALS: not a NIST SP 800-90A validated DRBG — no health tests, no
// prediction resistance, no entropy-source assessment.  It deterministically
// expands seed material that is already full-entropy.
// ---------------------------------------------------------------------------

var drbgDomain = func() *BitArray {
	b := make([]byte, 32)
	copy(b, "NL-FSCX-DRBG-V1\x00")
	return NewBitArray(256, new(big.Int).SetBytes(b))
}()

// DrbgMaxBlocks is the output-block limit per (re)seed (32 MiB).
const DrbgMaxBlocks = 1 << 20

// HDrbg is a forward-secure DRBG state: 256-bit state + output-block counter.
type HDrbg struct {
	state *BitArray
	// Blocks is the output-block counter (read/set externally only for
	// limit testing; DrbgGenerate refuses once Blocks reaches DrbgMaxBlocks).
	Blocks uint64
}

// DrbgSeed instantiates from full-entropy seed material (>= 32 bytes recommended).
func DrbgSeed(entropy, personalization []byte) *HDrbg {
	buf := make([]byte, 0, 9+8+len(entropy)+len(personalization))
	buf = append(buf, "DRBG-INIT"...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(entropy)))
	buf = append(buf, entropy...)
	buf = append(buf, personalization...)
	h := Hfscx256(buf, nil)
	return &HDrbg{state: NewBitArray(256, new(big.Int).SetBytes(h))}
}

// DrbgGenerate produces n bytes of output, ratcheting the state once per
// 32-byte block.  Returns (nil, false) once DrbgMaxBlocks would be exceeded
// (reseed required).
func (d *HDrbg) DrbgGenerate(n int) ([]byte, bool) {
	nBlocks := uint64((n + 31) / 32)
	if d.Blocks+nBlocks > DrbgMaxBlocks {
		return nil, false
	}
	out := make([]byte, 0, n+31)
	buf := make([]byte, 0, 32+8+8)
	for len(out) < n {
		buf = buf[:0]
		buf = append(buf, d.state.Bytes()...)
		buf = binary.BigEndian.AppendUint64(buf, d.Blocks)
		buf = append(buf, "DRBG-OUT"...)
		out = append(out, Hfscx256(buf, nil)...)
		d.state = NlFscxRevolveV1(d.state, drbgDomain, 64)
		d.Blocks++
	}
	return out[:n], true
}

// DrbgReseed mixes fresh entropy into the state and resets the block counter.
func (d *HDrbg) DrbgReseed(entropy []byte) {
	buf := make([]byte, 0, 11+32+8+len(entropy))
	buf = append(buf, "DRBG-RESEED"...)
	buf = append(buf, d.state.Bytes()...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(entropy)))
	buf = append(buf, entropy...)
	h := Hfscx256(buf, nil)
	d.state = NewBitArray(256, new(big.Int).SetBytes(h))
	d.Blocks = 0
}

// DrbgState returns the raw 32-byte internal state, for checkpointing the
// DRBG between invocations (see the CLI `rand --state` flow, TODO #119).
func (d *HDrbg) DrbgState() []byte { return d.state.Bytes() }

// DrbgFromState reconstructs a DRBG from a checkpointed 32-byte state and the
// output-block counter.  Inverse of DrbgState + .Blocks.
func DrbgFromState(state []byte, blocks uint64) *HDrbg {
	return &HDrbg{state: NewBitArray(256, new(big.Int).SetBytes(state)), Blocks: blocks}
}

// ---------------------------------------------------------------------------
// HKEX-RNL ring-arithmetic helpers (negacyclic Z_q[x]/(x^n+1))
// ---------------------------------------------------------------------------

// RNL protocol parameters (see SecurityProofs-4.md §11.4).
const (
	// RnlN is the ring dimension for HKEX-RNL (TODO #223).  Deliberately NOT tied
	// to the key width: the ring must be 1024 to reach 128-bit security, while the
	// derived session key stays 256 bits.  n=256 gives only ~32 Core-SVP bits and
	// n=512 only ~87 (TODO #216); n=768 is unsound because x^768+1 factors over Z,
	// so the ring CRT-splits and the instance projects down to ~39 bits.
	RnlN   = 1024
	RnlQ   = 65537 // Fermat prime (2^16+1)
	// RnlP is held at 4096 deliberately: lowering it buys security bits but costs
	// decoding failures (p=1024 measures ~1 handshake in 1500), and at n=1024
	// security is no longer the binding constraint.
	RnlP   = 4096  // public-key rounding modulus
	RnlPP  = 4     // reconciliation modulus (2 bits per coefficient)
	RnlEta = 1     // CBD eta: secret coefficients in {-1,0,1}
)

func rnlModPow(base, exp, mod int) int {
	r, b := 1, base%mod
	for exp > 0 {
		if exp&1 == 1 {
			r = r * b % mod
		}
		b = b * b % mod
		exp >>= 1
	}
	return r
}

type rnlTwEntry struct {
	psiPow    []int
	psiInvPow []int
	stageWFwd []int
	stageWInv []int
	invN      int
}

var rnlTwCache sync.Map // map[int]*rnlTwEntry

func rnlTwGet(n, q int) *rnlTwEntry {
	if val, ok := rnlTwCache.Load(n); ok {
		return val.(*rnlTwEntry)
	}
	e := &rnlTwEntry{psiPow: make([]int, n), psiInvPow: make([]int, n)}
	psi := rnlModPow(3, (q-1)/(2*n), q)
	psiInv := rnlModPow(psi, q-2, q)
	pw, pwInv := 1, 1
	for i := 0; i < n; i++ {
		e.psiPow[i] = pw
		e.psiInvPow[i] = pwInv
		pw = pw * psi % q
		pwInv = pwInv * psiInv % q
	}
	for length := 2; length <= n; length <<= 1 {
		w := rnlModPow(3, (q-1)/length, q)
		e.stageWFwd = append(e.stageWFwd, w)
		e.stageWInv = append(e.stageWInv, rnlModPow(w, q-2, q))
	}
	e.invN = rnlModPow(n, q-2, q)
	val, _ := rnlTwCache.LoadOrStore(n, e)
	return val.(*rnlTwEntry)
}

// rnlMulModQ computes a*b mod 65537 using the Fermat-prime identity.
// int64 arithmetic prevents overflow on 32-bit platforms (65536² > MaxInt32).
func rnlMulModQ(a, b int) int {
	x := int64(a) * int64(b)
	r := (x & 0xFFFF) - ((x >> 16) & 0xFFFF) + (x >> 32)
	if r < 0 {
		r += 65537
	}
	return int(r)
}

func rnlNTT(a []int, q int, invert bool) {
	n := len(a)
	tw := rnlTwGet(n, q)
	sw := tw.stageWFwd
	if invert {
		sw = tw.stageWInv
	}
	j := 0
	for i := 1; i < n; i++ {
		bit := n >> 1
		for ; j&bit != 0; bit >>= 1 {
			j ^= bit
		}
		j ^= bit
		if i < j {
			a[i], a[j] = a[j], a[i]
		}
	}
	for s, length := 0, 2; length <= n; length, s = length<<1, s+1 {
		w := sw[s]
		for i := 0; i < n; i += length {
			wn := 1
			for k := 0; k < length>>1; k++ {
				u := a[i+k]
				v := rnlMulModQ(a[i+k+length>>1], wn)
				a[i+k] = (u + v) % q
				a[i+k+length>>1] = (u - v + q) % q
				wn = rnlMulModQ(wn, w)
			}
		}
	}
	if invert {
		for i := range a {
			a[i] = rnlMulModQ(a[i], tw.invN)
		}
	}
}

// RnlPolyMul multiplies two polynomials in Z_q[x]/(x^n+1) using NTT.
func RnlPolyMul(f, g []int, q, n int) []int {
	tw := rnlTwGet(n, q)
	fa, ga := make([]int, n), make([]int, n)
	for i := 0; i < n; i++ {
		fa[i] = rnlMulModQ(f[i], tw.psiPow[i])
		ga[i] = rnlMulModQ(g[i], tw.psiPow[i])
	}
	rnlNTT(fa, q, false)
	rnlNTT(ga, q, false)
	ha := make([]int, n)
	for i := range ha {
		ha[i] = rnlMulModQ(fa[i], ga[i])
	}
	rnlNTT(ha, q, true)
	for i := range ha {
		ha[i] = rnlMulModQ(ha[i], tw.psiInvPow[i])
	}
	return ha
}

// RnlPolyAdd adds two polynomials coefficient-wise mod q.
func RnlPolyAdd(f, g []int, q int) []int {
	h := make([]int, len(f))
	for i := range f {
		h[i] = (f[i] + g[i]) % q
	}
	return h
}

// RnlRound rounds polynomial coefficients from Z_fromQ to Z_toP.
func RnlRound(poly []int, fromQ, toP int) []int {
	h := make([]int, len(poly))
	for i, c := range poly {
		h[i] = (c*toP + fromQ/2) / fromQ % toP
	}
	return h
}

// RnlLift lifts polynomial coefficients from Z_fromP to Z_toQ with centered rounding.
func RnlLift(poly []int, fromP, toQ int) []int {
	h := make([]int, len(poly))
	for i, c := range poly {
		h[i] = (c*toQ + fromP/2) / fromP % toQ
	}
	return h
}

// RnlMPoly returns the Ring-LWR public base polynomial m(x) = 1+x+x^{n-1}.
func RnlMPoly(n int) []int {
	p := make([]int, n)
	p[0], p[1], p[n-1] = 1, 1, 1
	return p
}

// RnlValidateMBlind returns true if poly looks like a uniform-random element of Z_q^n.
// Rejects sparse polys (non-zero count < n/4) and clustered polys (range < q/4).
// Call this before using a peer-supplied m_blind to detect substitution attacks.
func RnlValidateMBlind(poly []int, q int) bool {
	n := len(poly)
	nz := 0
	mn, mx := poly[0], poly[0]
	for _, c := range poly {
		if c != 0 {
			nz++
		}
		if c < mn {
			mn = c
		}
		if c > mx {
			mx = c
		}
	}
	return nz >= n/4 && mx-mn >= q/4
}

// RnlValidatePub is the peer PUBLIC-VALUE guard (TODO #371): RnlValidateMBlind's
// two tests over Z_p, applied to a peer's C (Alice's public key, or C_B in Bob's
// response).  An all-zero C makes s*C = 0 for every s, so K_raw is a constant and
// the session key depends only on the two public nonces.  Honest values clear
// both bounds by a wide margin.
func RnlValidatePub(poly []int) bool {
	return RnlValidateMBlind(poly, RnlP)
}

// RnlContributoryKdf derives the HKEX-RNL session key: HFSCX-256(K_raw || nA ||
// nB).  rawBits is the width K_raw is serialised at; nA and nB are the
// per-session nonces contributed by Alice and Bob, each exactly 32 bytes (pass
// make([]byte, 32) for an old-format peer that sends none).  The result is
// always 256 bits wide — a whole HFSCX-256 digest — regardless of rawBits.
//
// Binding K_raw to nonces from BOTH parties is TODO #89's RNG hardening: the
// raw Ring-LWR agreement is a function of the two key draws alone, so a party
// with a weak RNG would otherwise contribute a predictable session key on its
// own.
//
// TODO #261 (v6.1.0): C (rnl_contributory_kdf, herradura.h) and Java
// (HerraduraNl.rnlContributoryKdf) kept this in the SUITE; Go and Python kept
// private copies in their CLIs, so a caller using this package directly could
// complete an HKEX-RNL exchange and then derive the session key some other way.
// src/go/cli/herradura_cli.go now calls this.
func RnlContributoryKdf(kRaw *BitArray, rawBits int, nA, nB []byte) *BitArray {
	nb := rawBits / 8
	raw := kRaw.Bytes()
	if len(raw) > nb {
		raw = raw[len(raw)-nb:]
	}
	padded := make([]byte, nb)
	copy(padded[nb-len(raw):], raw)
	payload := append(append(padded, nA...), nB...)
	digest := Hfscx256(payload, nil)
	return NewBitArray(256, new(big.Int).SetBytes(digest))
}

// RnlRandPoly samples n uniform coefficients from Z_q using rejection sampling.
//
// The 24-bit draws are read from one buffer rather than three bytes at a time
// (TODO #293).  That is a read-pattern change only: same source, same
// threshold, same reduction, so the coefficient distribution and the
// consumption order of the CSPRNG stream are both unchanged -- which is what
// KAT/hkex_rnl.json pins.  It is not a micro-optimisation.  At the deployed
// n = 1024 the per-draw form costs 0.614 ms against 0.031 ms buffered (19.9x),
// and since a handshake is 1.517 ms, ONE polynomial was 40% of it -- more than
// all four RnlPolyMul calls together.  The cost is crypto/rand.Read's per-call
// overhead, not entropy and not the arithmetic; RnlCBDPoly below has always
// drawn its whole buffer in one call.
func RnlRandPoly(n, q int) []int {
	p := make([]int, n)
	threshold := (1 << 24) - (1<<24)%q
	// n draws plus ~1.6% slack: the rejection rate is (2^24 mod q)/2^24, which
	// is 0.39% at q = 65537.  A run of rejections that outlasts the slack
	// refills rather than reading short, so correctness does not depend on the
	// margin being generous enough -- only the read count does.
	buf := make([]byte, 3*(n+n/64+8))
	pos := len(buf)
	for i := 0; i < n; {
		if pos+3 > len(buf) {
			if _, err := rand.Read(buf); err != nil {
				log.Fatalf("rand.Read: %s", err)
			}
			pos = 0
		}
		v := int(buf[pos])<<16 | int(buf[pos+1])<<8 | int(buf[pos+2])
		pos += 3
		if v < threshold {
			p[i] = v % q
			i++
		}
	}
	return p
}

// RnlCBDPoly samples n coefficients from CBD(eta=1): values in {-1,0,1} mod q.
// TODO #295: RnlCBDPoly implements CBD(1) and only CBD(1) -- the bit-pair
// extraction below (two bits per coefficient, four coefficients per byte) IS
// eta = 1 written out.  Python's _rnl_cbd_poly has a general eta > 1 branch;
// Go, C and Java have the fast path alone, and until #295 that was silent:
// RnlEta was declared here, compared against the other three by
// spec/check_language_parity.py's PARAMETERS axis, and read by nothing, so
// raising it would have moved Python's secret distribution and left this
// sampling CBD(1) with every check green.
//
// The guard below fails the BUILD if RnlEta leaves 1, in both directions:
// uint(RnlEta-1) does not fit a uint when RnlEta is 0 and uint(1-RnlEta) does
// not when it exceeds 1.  An assertion rather than a general path is the
// recorded decision -- see the matching comment in herradura.h.
const _ = uint(RnlEta-1) | uint(1-RnlEta)

func RnlCBDPoly(n, q int) []int {
	p := make([]int, n)
	buf := make([]byte, (n+3)/4)
	if _, err := rand.Read(buf); err != nil {
		log.Fatalf("rand.Read: %s", err)
	}
	for i := range p {
		off := (i & 3) * 2
		a := int(buf[i>>2]>>off) & 1
		b := int(buf[i>>2]>>(off+1)) & 1
		p[i] = (a - b + q) % q
	}
	return p
}

// RnlBitsToBitArray extracts key bits: coefficient >= pp/2 → bit 1.
func RnlBitsToBitArray(poly []int, pp, size int) *BitArray {
	threshold := pp / 2
	ba := NewZero(size)
	for i := 0; i < size && i < len(poly); i++ {
		if poly[i] >= threshold {
			ba.SetBit(i, 1)
		}
	}
	return ba
}

// RnlKeygen generates a secret polynomial s and public key C = round(m·s).
func RnlKeygen(mBlind []int, n, q, p int) ([]int, []int) {
	s := RnlCBDPoly(n, q)
	ms := RnlPolyMul(mBlind, s, q, n)
	c := RnlRound(ms, q, p)
	return s, c
}

// RnlHint returns the 2-bit Peikert cross-rounding hint for the first len(kPoly)/2 coefficients.
func RnlHint(kPoly []int, q int) []byte {
	n := len(kPoly)
	hint := make([]byte, (n+7)/8) // n/2 coeffs × 2 bits = n bits = n/8 bytes
	for i := 0; i < n/2; i++ {
		c := kPoly[i]
		r := (8*c + q/4) / q % 4
		hint[i/4] |= byte(r << uint((i%4)*2))
	}
	return hint
}

// RnlReconcileBits extracts keyBits key bits using the 2-bit Peikert hint (keyBits/2 coefficients).
func RnlReconcileBits(kPoly []int, hint []byte, q, pp, keyBits int) *BitArray {
	qq := q / 4
	ba := NewZero(keyBits)
	for i := 0; i < keyBits/2 && i < len(kPoly); i++ {
		c := kPoly[i]
		h := int((hint[i/4] >> uint((i%4)*2)) & 3)
		b := (4*c + (2*h+1)*qq) / q % pp // pp=4 → b ∈ {0,1,2,3}
		ba.SetBit(2*i, b&1)
		ba.SetBit(2*i+1, (b>>1)&1)
	}
	return ba
}

// RnlAgree computes raw key bits with Peikert reconciliation.
// Reconciler (hintIn==nil): generates hint; returns (K_raw, hint).
// Receiver  (hintIn!=nil):  uses provided hint; returns (K_raw, nil).
// SECURITY: the hint vector is transmitted unauthenticated. An active adversary
// who tampers with hintIn can steer the reconciled key. HKEX-RNL provides key
// agreement only; the caller must authenticate the transcript (e.g. via HPKS-NL
// or a MAC over bPub||hint) before using the derived key.
func RnlAgree(s, cOther []int, q, p, pp, n, keyBits int, hintIn []byte) (*BitArray, []byte) {
	cLifted := RnlLift(cOther, p, q)
	kPoly := RnlPolyMul(s, cLifted, q, n)
	if hintIn == nil {
		hintIn = RnlHint(kPoly, q)
		return RnlReconcileBits(kPoly, hintIn, q, pp, keyBits), hintIn
	}
	return RnlReconcileBits(kPoly, hintIn, q, pp, keyBits), nil
}

// ---------------------------------------------------------------------------
// Stern-F: Code-Based PQC (HPKS-Stern-F / HPKE-Stern-F)
// ---------------------------------------------------------------------------

// Stern-F default parameters for full-security targets (C/Go/Python suite).
const (
	SdfNRows            = 256 / 2  // 128 parity-check rows
	SdfT                = 256 / 16 // 16 error weight
	SdfRounds           = 32       // ZKP rounds (soundness (2/3)^32; demo only)
	SdfProductionRounds = 206      // rounds for 128-bit soundness with SternGrindBits of grinding (TODO #500; 219 before)
	SternGrindBits      = 8        // bits of grinding on the Fiat-Shamir challenge (TODO #500)
	// SdfMaxRounds bounds a round count decoded from a PEM, mirroring
	// herradura.h's SDF_MAX_ROUNDS (TODO #236, #240).  A hostile signature must
	// not be able to name 2^31 rounds and have the reader allocate for it.
	// Generous next to the 219 needed for 128-bit soundness, and it bounds the
	// largest allocation at a few MiB.
	SdfMaxRounds = 4096
)

// sternT and sternNRows scale the Stern-F parameters to a runtime width.
//
// TODO #295.  Go's Stern is width-parametric -- n is an argument, where C
// compiles for a single KEYBITS -- so every call site used to write the RATIO
// as a literal (`n / 16`, `seed.Size() / 2`) and SdfT and SdfNRows above were
// read by NOTHING but two banner Printf calls.  That is worse than an unused
// constant: the banner printed SdfT while the code derived its own weight, so
// retuning the constant would have moved the printed parameter and left the
// actual one at n/16, in a protocol where a mismatched error weight is a total
// interop break.  Deriving from the constant instead makes it govern the code,
// which is what #295's use census checks.
//
// The constants are the values at the suite's 256-bit reference width (C
// writes them as KEYBITS/2 and KEYBITS/16), so scaling by n/256 reproduces the
// ratio exactly at every width the suite uses: 256 -> (128, 16) as before, and
// 32 -> (16, 2), which is the assembly and Arduino target's N=32, t=2.
func sternT(n int) int     { return n * SdfT / 256 }
func sternNRows(n int) int { return n * SdfNRows / 256 }

// SternHash is the Stern-F chain hash (TODO #348, v12.0.0):
// HFSCX-256-DS(0x31, ds || item_0 || ... || item_{k-1}), truncated to the items'
// width.  ds is the domain-separation tag (0=challenge, 1=c0, 2=c1, 3=c2, 4=KEM)
// (TODO #36, v1.6.1).  Until v11.x each item was absorbed as
// h <- NlFscxRevolveV1(h ^ v, ROL(v, n/8), n/4) and the result finalized with
// HFSCX-256 (TODO #43); that put the item in v1's B, where a zero item made the
// round affine-nilpotent (SecurityProofs-10.md §11.75).
func SternHash(ds int, items ...*BitArray) *BitArray {
	n := 256
	if len(items) > 0 {
		n = items[0].Size()
	}
	buf := []byte{byte(ds)}
	for _, v := range items {
		if v.Size() != n {
			panic(fmt.Sprintf("SternHash: E_MIXED_WIDTH (%d vs %d)", n, v.Size()))
		}
		buf = append(buf, v.Bytes()...)
	}
	digest := Hfscx256DS(sternDsHash, buf, nil)
	return NewFromBytes(digest[:n/8], 0, n)
}

// SternMatrixRow generates row i of the parity-check matrix, finalized with
// HFSCX-256 to remove range compression (TODO #88, v1.9.35).
func SternMatrixRow(seed *BitArray, row int) *BitArray {
	n := seed.Size()
	sxr := seed.Xor(NewBitArray(n, big.NewInt(int64(row&0xFF))))
	raw := NlFscxRevolveV1(sxr.RotateLeft(n/8), seed, n/4)
	digest := Hfscx256(raw.Bytes(), nil)
	return NewFromBytes(digest[:n/8], 0, n)
}

// SternBuildH precomputes all n/2 rows of the parity-check matrix.
// Hot paths (sign/verify) call this once and reuse H via sternSyndromeH.
func SternBuildH(seed *BitArray) []*BitArray {
	nRows := sternNRows(seed.Size())
	H := make([]*BitArray, nRows)
	for i := range H {
		H[i] = SternMatrixRow(seed, i)
	}
	return H
}

// sternSyndromeH computes H·e^T mod 2 from a prebuilt H matrix.
func sternSyndromeH(H []*BitArray, e *BitArray) *big.Int {
	syn := new(big.Int)
	for i, row := range H {
		if row.And(e).Popcount()%2 == 1 {
			syn.SetBit(syn, i, 1)
		}
	}
	return syn
}

// SternSyndrome computes H·e^T mod 2.
// One-off wrapper; hot paths should use SternBuildH + sternSyndromeH.
func SternSyndrome(seed, e *BitArray) *big.Int {
	return sternSyndromeH(SternBuildH(seed), e)
}

// SyndrToBA stores a syndrome *big.Int in the low bits of a BitArray.  One of
// the two named crossings of the math/big boundary (see NewBitArray): a Stern
// syndrome is an n/2-bit value this port still carries as a *big.Int.
func SyndrToBA(n int, syn *big.Int) *BitArray {
	return NewBitArray(n, syn)
}

// SternGenPerm derives a Fisher-Yates permutation deterministically from piSeed.
// Counter-mode extraction: all n/8 bytes of each state block are consumed as
// sequential 32-bit draws before advancing the state (no entropy wasted).
// CT-01 (TODO #129 Batch 3): draws exactly one 32-bit word per swap and maps
// it to [0, range) via Lemire's multiply-shift (j = (v * range) >> 32)
// instead of rejection sampling, so the loop/state-advance count no longer
// depends on piSeed -- closes the timing leak dudect measured in the C
// implementation's prior rejection-sampling version (SecurityProofs-7.md
// SS11.11). Relative modulo bias is < range/2^32, negligible at range <=
// KEYBITS. Must stay bit-identical with the C and Python implementations.
func SternGenPerm(piSeed *BitArray, N int) []int {
	n := piSeed.Size()
	nb := n / 8
	key := piSeed.RotateLeft(n / 8)
	st := piSeed.Copy()
	perm := make([]int, N)
	for i := range perm {
		perm[i] = i
	}
	var stBytes []byte
	cursor := nb // force state advance on first draw
	for i := N - 1; i > 0; i-- {
		range_ := uint64(i + 1)
		if cursor+4 > nb {
			st = NlFscxV1(st, key)
			stBytes = st.Bytes()
			cursor = 0
		}
		v := uint32(stBytes[cursor])<<24 | uint32(stBytes[cursor+1])<<16 |
			uint32(stBytes[cursor+2])<<8 | uint32(stBytes[cursor+3])
		cursor += 4
		j := int((uint64(v) * range_) >> 32)
		perm[i], perm[j] = perm[j], perm[i]
	}
	return perm
}

// SternApplyPerm applies permutation perm: out[perm[i]] = v[i].
// Branchless: SetBit is called unconditionally with Bit(i) (0 or 1).
func SternApplyPerm(perm []int, v *BitArray) *BitArray {
	N := v.Size()
	out := NewZero(N)
	for i := 0; i < N; i++ {
		out.SetBit(perm[i], v.Bit(i))
	}
	return out
}

// SternRandError generates a weight-t error vector by 4-byte rejection
// sampling into a set -- the scheme Python's _csprng_weight_t and Java's
// csprngWeightT already used, adopted here by TODO #296.
//
// This was a partial Fisher-Yates over crypto/rand.Int, and C's was a partial
// Fisher-Yates drawing ONE byte per step against a shrinking range: three
// distinct schemes for one primitive across four languages.  All three were
// unbiased, so nothing produced a wrong distribution; what was wrong is that a
// primitive with three consumption orders cannot be pinned against itself, and
// local randomness that reaches no artifact has no other check available
// (TODO #294).  Adopting an existing scheme verbatim rather than inventing a
// fourth correct one is #294's precedent.
//
// The 4-byte read is deliberately NOT buffered the way RnlRandPoly's is: t is
// 16 at the deployed width, so there is no #293-shaped cost here, and an
// unbuffered read is what makes the byte-for-byte stream consumption identical
// to the other three ports -- which is the property KAT/sampler_replay.json
// pins.
func SternRandError(n, t int) *BitArray {
	const span = uint64(1) << 32
	threshold := span - span%uint64(n)
	e := NewZero(n)
	buf := make([]byte, 4)
	for count := 0; count < t; {
		if _, err := rand.Read(buf); err != nil {
			log.Fatalf("rand.Read: %s", err)
		}
		v := uint64(buf[0])<<24 | uint64(buf[1])<<16 | uint64(buf[2])<<8 | uint64(buf[3])
		if v >= threshold {
			continue
		}
		pos := int(v % uint64(n))
		if e.Bit(pos) == 1 {
			continue // already chosen
		}
		e.SetBit(pos, 1)
		count++
	}
	return e
}

// SternFKeygen generates (seed, e, syndrome): random seed, weight-t error, H·e^T.
func SternFKeygen(n int) (*BitArray, *BitArray, *big.Int) {
	seed := NewRandBitArray(n)
	e := SternRandError(n, sternT(n))
	return seed, e, SternSyndrome(seed, e)
}

// Grinding the Fiat-Shamir challenge (TODO #500, v26.0.0; SPEC.md §11).  The
// challenge seed S (the short form's N-bit chSt, the long form's 256-bit state,
// the ring's D) is not used directly: the signer takes the smallest 32-bit
// counter g whose work hash has its top SternGrindBits bits zero, and the
// challenges come from the seed hash of (S, g):
//
//	work(S, g) = HFSCX-256-DS(0x35, 0x00 || S || g_be32)
//	seed(S, g) = HFSCX-256-DS(0x35, 0x01 || S || g_be32)
const sternGrindDS = 0x35

func sternGrindHash(which byte, S []byte, g uint32) []byte {
	buf := make([]byte, 0, 1+len(S)+4)
	buf = append(buf, which)
	buf = append(buf, S...)
	buf = append(buf, byte(g>>24), byte(g>>16), byte(g>>8), byte(g))
	return Hfscx256DS(sternGrindDS, buf, nil)
}

// SternGrindOK reports whether g's work hash over S has its top SternGrindBits bits zero.
func SternGrindOK(S []byte, g uint32) bool {
	d := sternGrindHash(0x00, S, g)
	w := SternGrindBits
	i := 0
	for ; w >= 8; i, w = i+1, w-8 {
		if d[i] != 0 {
			return false
		}
	}
	return w == 0 || d[i]>>uint(8-w) == 0
}

// SternGrindSeed is the 256-bit challenge seed for (S, g).
func SternGrindSeed(S []byte, g uint32) []byte { return sternGrindHash(0x01, S, g) }

// SternGrind is the signer's search: the smallest counter g with SternGrindOK(S, g).
func SternGrind(S []byte) uint32 {
	var g uint32
	for !SternGrindOK(S, g) {
		if g == 0xFFFFFFFF {
			log.Fatalf("Stern grinding: no counter below 2^32")
		}
		g++
	}
	return g
}

// sternFsChallenges derives the challenges; with search it grinds and stores
// the counter in *grind, otherwise it checks *grind's work first (ok false if
// that fails).
func sternFsChallenges(rounds int, msg *BitArray, c0, c1, c2 []*BitArray, grind *uint32, search bool) ([]int, bool) {
	n := msg.Size()
	// chSt = SternHash(0, msg, c0[0], c1[0], c2[0], ...) (TODO #348)
	flat := []*BitArray{msg}
	for i := 0; i < rounds; i++ {
		flat = append(flat, c0[i], c1[i], c2[i])
	}
	chSt := SternHash(0, flat...)
	S := chSt.Bytes()
	if search {
		*grind = SternGrind(S)
	} else if !SternGrindOK(S, *grind) {
		return nil, false
	}
	chSt = NewBitArray(n, new(big.Int).SetBytes(SternGrindSeed(S, *grind)[:n/8]))
	chals := make([]int, rounds)
	for i := 0; i < rounds; i++ {
		idxBA := NewBitArray(n, big.NewInt(int64(i))) // whole round index (TODO #390)
		chSt = NlFscxV1(chSt, idxBA)
		chals[i] = int(uint32(chSt.LowUint64()) % 3)
	}
	return chals, true
}

// SternRound holds one round of a Stern ZKP signature.
type SternRound struct {
	C0, C1, C2   *BitArray
	B            int
	RespA, RespB *BitArray
}

// SternSig is a Fiat-Shamir Stern signature.
type SternSig struct {
	Rounds []SternRound
	Grind  uint32 // the grinding counter (TODO #500)
}

// HpksSternFSign produces a Stern-F signature over msg using secret (e, seed).
func HpksSternFSign(msg, e, seed *BitArray, rounds int) *SternSig {
	if rounds < SdfProductionRounds {
		log.Printf("WARNING: HpksSternFSign called with rounds=%d < SdfProductionRounds=%d; "+
			"Stern signatures have sub-128-bit soundness (demo only)", rounds, SdfProductionRounds)
	}
	n := msg.Size()
	H := SternBuildH(seed)
	sig := &SternSig{Rounds: make([]SternRound, rounds)}
	type rtmp struct{ r, y, pi, sr, sy *BitArray }
	tmp := make([]rtmp, rounds)
	c0s := make([]*BitArray, rounds)
	c1s := make([]*BitArray, rounds)
	c2s := make([]*BitArray, rounds)

	for i := 0; i < rounds; i++ {
		// UNIFORM r since v8.0.0 (TODO #298).  It was drawn weight-t, which
		// put every weight check on the prover's own blinding value and left
		// wt(e) unbound -- see HpksSternFVerify's b = 0 case.
		r := NewRandBitArray(n)
		y := e.Xor(r)
		pi := NewRandBitArray(n)
		perm := SternGenPerm(pi, n)
		sr := SternApplyPerm(perm, r)
		sy := SternApplyPerm(perm, y)
		hrBA := SyndrToBA(n, sternSyndromeH(H, r))
		c0 := SternHash(1, pi, hrBA)
		c1 := SternHash(2, sr)
		c2 := SternHash(3, sy)
		tmp[i] = rtmp{r, y, pi, sr, sy}
		sig.Rounds[i].C0 = c0
		sig.Rounds[i].C1 = c1
		sig.Rounds[i].C2 = c2
		c0s[i] = c0
		c1s[i] = c1
		c2s[i] = c2
	}
	chals, _ := sternFsChallenges(rounds, msg, c0s, c1s, c2s, &sig.Grind, true)
	for i := 0; i < rounds; i++ {
		bv := chals[i]
		sig.Rounds[i].B = bv
		switch bv {
		case 0:
			sig.Rounds[i].RespA = tmp[i].sr
			sig.Rounds[i].RespB = tmp[i].sy
		case 1:
			sig.Rounds[i].RespA = tmp[i].pi
			sig.Rounds[i].RespB = tmp[i].r
		default:
			sig.Rounds[i].RespA = tmp[i].pi
			sig.Rounds[i].RespB = tmp[i].y
		}
	}
	return sig
}

// HpksSternFVerify verifies a Stern-F signature. Returns true iff valid.
func HpksSternFVerify(msg *BitArray, sig *SternSig, seed *BitArray, syndrome *big.Int) bool {
	rounds := len(sig.Rounds)
	n := msg.Size()
	t := sternT(n)
	H := SternBuildH(seed)
	c0s := make([]*BitArray, rounds)
	c1s := make([]*BitArray, rounds)
	c2s := make([]*BitArray, rounds)
	for i, r := range sig.Rounds {
		c0s[i] = r.C0
		c1s[i] = r.C1
		c2s[i] = r.C2
	}
	grind := sig.Grind
	chals, ok := sternFsChallenges(rounds, msg, c0s, c1s, c2s, &grind, false)
	if !ok {
		return false // the grinding work first (TODO #500)
	}
	for i, r := range sig.Rounds {
		if chals[i] != r.B {
			return false
		}
	}
	for _, r := range sig.Rounds {
		switch r.B {
		case 0:
			if !SternHash(2, r.RespA).Equal(r.C1) {
				return false
			}
			if !SternHash(3, r.RespB).Equal(r.C2) {
				return false
			}
			// wt(sigma(r) XOR sigma(y)) = wt(sigma(e)) = wt(e).  THIS is the
			// check that binds the witness to weight t; until v8.0.0 it read
			// r.RespA.Popcount(), i.e. wt(sigma(r)), which binds only the
			// prover's own blinding value (TODO #298).
			if r.RespA.Xor(r.RespB).Popcount() != t {
				return false
			}
		case 1:
			hrBA := SyndrToBA(n, sternSyndromeH(H, r.RespB))
			if !SternHash(1, r.RespA, hrBA).Equal(r.C0) {
				return false
			}
			sr2 := SternApplyPerm(SternGenPerm(r.RespA, n), r.RespB)
			if !SternHash(2, sr2).Equal(r.C1) {
				return false
			}
		default:
			hysBA := SyndrToBA(n, new(big.Int).Xor(sternSyndromeH(H, r.RespB), syndrome))
			if !SternHash(1, r.RespA, hysBA).Equal(r.C0) {
				return false
			}
			sy2 := SternApplyPerm(SternGenPerm(r.RespA, n), r.RespB)
			if !SternHash(3, sy2).Equal(r.C2) {
				return false
			}
		}
	}
	return true
}

// HpkeSternFEncap generates K = hash(seed, e'), ct = H·e'^T (Niederreiter KEM).
// Returns (K, ct, e'). e' is returned for demo decap; production needs QC-MDPC decoder.
func HpkeSternFEncap(seed *BitArray, n int) (*BitArray, *big.Int, *BitArray) {
	ePrime := SternRandError(n, sternT(n))
	ct := SternSyndrome(seed, ePrime)
	return SternHash(4, seed, ePrime), ct, ePrime
}

// HpkeSternFDecapKnown recomputes K = hash(seed, e') given e' directly (demo only).
func HpkeSternFDecapKnown(ePrime, seed *BitArray) *BitArray {
	return SternHash(4, seed, ePrime)
}

// ---------------------------------------------------------------------------
// Stern-F long form: N > 256 (TODO #382 stage 2, v16.0.0)
//
// The 128-bit parameter set is N = 2304, k = N/2 = 1152, t = N/16 = 144.  Its
// vectors are wider than BitArray's 256-bit capacity, so this path carries
// them as N/8-byte big-endian strings (integer bit i at byte N/8-1-i/8, bit
// i%8) and keeps BitArray for the 256-bit values.  The protocol is the short
// form's; the rules that change (all from Python's long-form block, which
// SPEC.md §11 restates):
//
//	hash     H_ds(x...) = HFSCX-256-DS(0x31, ds || x...), all 256 bits;
//	         commitments are 256 bits.
//	matrix   sk = H_6(seed); row i = chunk(i, 0) || ... || chunk(i, N/256-1),
//	         chunk(i, c) = HFSCX-256(i_hi || i_lo || c) with sk as the initial
//	         chaining value.
//	perm     SternGenPerm on the 256-bit k = H_5(piSeed), over N positions.
//	message  256 bits; the Fiat-Shamir state advances by NlFscxV1 at 256 bits.
// ---------------------------------------------------------------------------

// SternLongN is the long form's one listed code length (TODO #382).
const SternLongN = 2304

const (
	sternLW        = 256 // hash, commitment and message width
	sternLDsPerm   = 5   // H_5(piSeed): the permutation generator's key
	sternLDsMatrix = 6   // H_6(seed): the matrix expander's chaining value
)

// SternIsLong reports whether a Stern-F code length takes the long form.
func SternIsLong(n int) bool { return n > 256 }

func sternLCheck(n int) {
	if n <= 256 || n%256 != 0 {
		panic(fmt.Sprintf("Stern-F long form: N = %d (expected a multiple of 256 above 256)", n))
	}
}

// sternLHash is H_ds = HFSCX-256-DS(0x31, ds || items), all 256 bits.
func sternLHash(ds int, items ...[]byte) *BitArray {
	buf := []byte{byte(ds)}
	for _, it := range items {
		buf = append(buf, it...)
	}
	return NewFromBytes(Hfscx256DS(sternDsHash, buf, nil), 0, sternLW)
}

func sternLBit(v []byte, i int) byte { return (v[len(v)-1-i/8] >> uint(i%8)) & 1 }

func sternLXor(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func sternLPopcount(v []byte) int {
	c := 0
	for _, x := range v {
		c += bits.OnesCount8(x)
	}
	return c
}

// SternLBuildH returns the N/2 rows of H, each N/8 bytes.
func SternLBuildH(seed []byte) [][]byte {
	n := len(seed) * 8
	sternLCheck(n)
	sk := sternLHash(sternLDsMatrix, seed).Bytes()
	rows := make([][]byte, n/2)
	for i := range rows {
		row := make([]byte, 0, n/8)
		for c := 0; c < n/256; c++ {
			row = append(row, Hfscx256([]byte{byte(i >> 8), byte(i), byte(c)}, sk)...)
		}
		rows[i] = row
	}
	return rows
}

// SternLSyndromeH returns H e^T as an N-bit string (bit i = row i; the high
// half is zero), the form in which the protocol hashes it.
func SternLSyndromeH(H [][]byte, e []byte) []byte {
	out := make([]byte, len(e))
	for i, row := range H {
		p := 0
		for k := 0; k+8 <= len(e); k += 8 {
			p ^= bits.OnesCount64(binary.BigEndian.Uint64(row[k:]) & binary.BigEndian.Uint64(e[k:]))
		}
		if p&1 == 1 {
			out[len(out)-1-i/8] |= 1 << uint(i%8)
		}
	}
	return out
}

// SternLSyndrome is the one-off form (keygen, pkey --pubout).
func SternLSyndrome(seed, e []byte) []byte { return SternLSyndromeH(SternLBuildH(seed), e) }

func sternLGenPerm(piSeed []byte) []int {
	return SternGenPerm(sternLHash(sternLDsPerm, piSeed), len(piSeed)*8)
}

func sternLApplyPerm(perm []int, v []byte) []byte {
	out := make([]byte, len(v))
	for i := range perm {
		p := perm[i]
		out[len(out)-1-p/8] |= sternLBit(v, i) << uint(p%8)
	}
	return out
}

// SternLRandError draws the weight-N/16 error: SternRandError's 4-byte
// rejection scheme, byte for byte, on N positions.
func SternLRandError(n int) []byte {
	const span = uint64(1) << 32
	threshold := span - span%uint64(n)
	e := make([]byte, n/8)
	buf := make([]byte, 4)
	for count := 0; count < n/16; {
		if _, err := rand.Read(buf); err != nil {
			log.Fatalf("rand.Read: %s", err)
		}
		v := uint64(buf[0])<<24 | uint64(buf[1])<<16 | uint64(buf[2])<<8 | uint64(buf[3])
		if v >= threshold {
			continue
		}
		pos := int(v % uint64(n))
		if sternLBit(e, pos) == 1 {
			continue
		}
		e[len(e)-1-pos/8] |= 1 << uint(pos%8)
		count++
	}
	return e
}

// SternLKeygen returns (seed, e, syndrome) at code length n: an N-bit seed,
// then the error.
func SternLKeygen(n int) ([]byte, []byte, []byte) {
	sternLCheck(n)
	seed := make([]byte, n/8)
	if _, err := rand.Read(seed); err != nil {
		log.Fatalf("ERROR while generating random string: %s", err)
	}
	e := SternLRandError(n)
	return seed, e, SternLSyndrome(seed, e)
}

// SternLRound is one round of a long-form signature: 256-bit commitments and
// two N/8-byte responses.
type SternLRound struct {
	C0, C1, C2   *BitArray
	B            int
	RespA, RespB []byte
}

// SternLSig is a long-form Fiat-Shamir Stern signature.
type SternLSig struct {
	Rounds []SternLRound
	Grind  uint32 // the grinding counter (TODO #500)
}

type sternLSecrets struct{ r, y, pi, sr, sy []byte }

// sternLCommit is one prover round on the caller's uniform r and pi (drawn in
// that order).
func sternLCommit(H [][]byte, e, r, pi []byte, n int) (SternLRound, sternLSecrets) {
	y := sternLXor(e, r)
	perm := sternLGenPerm(pi)
	hr := SternLSyndromeH(H, r)
	sr := sternLApplyPerm(perm, r)
	sy := sternLApplyPerm(perm, y)
	return SternLRound{C0: sternLHash(1, pi, hr), C1: sternLHash(2, sr), C2: sternLHash(3, sy)},
		sternLSecrets{r, y, pi, sr, sy}
}

func sternLRespond(rnd *SternLRound, s sternLSecrets) {
	switch rnd.B {
	case 0:
		rnd.RespA, rnd.RespB = s.sr, s.sy
	case 1:
		rnd.RespA, rnd.RespB = s.pi, s.r
	default:
		rnd.RespA, rnd.RespB = s.pi, s.y
	}
}

func sternLFsState(msg *BitArray, rounds []SternLRound) *BitArray {
	items := [][]byte{msg.Bytes()}
	for _, r := range rounds {
		items = append(items, r.C0.Bytes(), r.C1.Bytes(), r.C2.Bytes())
	}
	return sternLHash(0, items...)
}

func sternLNextChallenge(st *BitArray, i int) (*BitArray, int) {
	st = NlFscxV1(st, NewBitArray(sternLW, big.NewInt(int64(i))))
	return st, int(uint32(st.LowUint64()) % 3)
}

func sternLCheckRound(rnd SternLRound, H [][]byte, syndrome []byte, n int) bool {
	if len(rnd.RespA) != n/8 || len(rnd.RespB) != n/8 {
		return false
	}
	switch rnd.B {
	case 0:
		return sternLHash(2, rnd.RespA).Equal(rnd.C1) &&
			sternLHash(3, rnd.RespB).Equal(rnd.C2) &&
			sternLPopcount(sternLXor(rnd.RespA, rnd.RespB)) == n/16
	case 1:
		sv := sternLApplyPerm(sternLGenPerm(rnd.RespA), rnd.RespB)
		return sternLHash(1, rnd.RespA, SternLSyndromeH(H, rnd.RespB)).Equal(rnd.C0) &&
			sternLHash(2, sv).Equal(rnd.C1)
	case 2:
		sv := sternLApplyPerm(sternLGenPerm(rnd.RespA), rnd.RespB)
		hys := sternLXor(SternLSyndromeH(H, rnd.RespB), syndrome)
		return sternLHash(1, rnd.RespA, hys).Equal(rnd.C0) && sternLHash(3, sv).Equal(rnd.C2)
	}
	return false
}

func sternLMsgCheck(msg *BitArray) {
	if msg.Size() != sternLW {
		panic("Stern-F long form: the message is 256 bits")
	}
}

// HpksSternLSign signs a 256-bit msg with the long-form key (e, seed).
func HpksSternLSign(msg *BitArray, e, seed []byte, rounds int) *SternLSig {
	sternLMsgCheck(msg)
	n := len(seed) * 8
	H := SternLBuildH(seed)
	sig := &SternLSig{Rounds: make([]SternLRound, rounds)}
	sec := make([]sternLSecrets, rounds)
	for i := range sig.Rounds {
		r, pi := make([]byte, n/8), make([]byte, n/8)
		if _, err := rand.Read(r); err != nil {
			log.Fatalf("ERROR while generating random string: %s", err)
		}
		if _, err := rand.Read(pi); err != nil {
			log.Fatalf("ERROR while generating random string: %s", err)
		}
		sig.Rounds[i], sec[i] = sternLCommit(H, e, r, pi, n)
	}
	st := sternLFsState(msg, sig.Rounds)
	sig.Grind = SternGrind(st.Bytes()) // TODO #500
	st = NewBitArray(sternLW, new(big.Int).SetBytes(SternGrindSeed(st.Bytes(), sig.Grind)))
	for i := range sig.Rounds {
		st, sig.Rounds[i].B = sternLNextChallenge(st, i)
		sternLRespond(&sig.Rounds[i], sec[i])
	}
	return sig
}

// HpksSternLVerify verifies a long-form signature against (seed, syndrome).
func HpksSternLVerify(msg *BitArray, sig *SternLSig, seed, syndrome []byte) bool {
	if msg.Size() != sternLW || len(sig.Rounds) == 0 {
		return false
	}
	n := len(seed) * 8
	st := sternLFsState(msg, sig.Rounds)
	if !SternGrindOK(st.Bytes(), sig.Grind) { // TODO #500: the work first
		return false
	}
	st = NewBitArray(sternLW, new(big.Int).SetBytes(SternGrindSeed(st.Bytes(), sig.Grind)))
	for i, r := range sig.Rounds {
		var b int
		st, b = sternLNextChallenge(st, i)
		if b != r.B {
			return false
		}
	}
	H := SternLBuildH(seed)
	for _, r := range sig.Rounds {
		if !sternLCheckRound(r, H, syndrome, n) {
			return false
		}
	}
	return true
}

// HpkeSternLEncap is the long-form demo KEM: (K = H_4(seed, e'), ct = H e'^T, e').
func HpkeSternLEncap(seed []byte) (*BitArray, []byte, []byte) {
	n := len(seed) * 8
	eP := SternLRandError(n)
	return HpkeSternLDecapKnown(eP, seed), SternLSyndrome(seed, eP), eP
}

// HpkeSternLDecapKnown recomputes K = H_4(seed, e') (demo only).
func HpkeSternLDecapKnown(eP, seed []byte) *BitArray { return sternLHash(4, seed, eP) }

// ---------------------------------------------------------------------------
// HPKS-Ring: ONE Stern proof over a block-diagonal statement (TODO #415, v20.0.0)
//
// Replaces the OR-composition of k Stern proofs (TODO #78.I), which was
// existentially forgeable with no member's key: it split each round's
// challenge across the members mod 3, and a party without the witness answers
// two of Stern's three challenges, so two keyless members covered every
// residue.  Here each round has ONE challenge for one statement only a
// member's key satisfies.  SPEC.md §11.2 is normative; herradura.h's
// stern_ring_sign and Python's hpks_stern_ring_sign are the same algorithm,
// draw for draw (KAT/operation_replay.json pins both widths).
//
//	statement  H~ = diag([H_1|s_1], ..., [H_k|s_k]), members sorted by
//	           seed || syndrome (duplicates refused); z = (x_1..x_k ; c), c a
//	           k-bit indicator, H~ z = 0 and z in S = { one c_p = 1,
//	           wt(x_p) = t, every other x_q = 0 }.
//	round      draws r (k blocks, then the indicator masked to k bits),
//	           pi_seed, salt1, salt2; c0 = H_1(pi_seed || H~ r),
//	           c1 = H_2(salt1 || Pi r), c2 = H_3(salt2 || Pi y), y = r + z.
//	wire       D = H_0(0x02 || n || k || rounds || msg || ring || c0 c1 c2 ...)
//	           then per round the unopened commitment and the opening.
//	hash       H_tag(x) = HFSCX-256-DS(0x32, tag || x).
// ---------------------------------------------------------------------------

const (
	ringDS         = 0x32
	ringVersion    = 2
	RingMaxMembers = 1024
	ringTCh        = 0
	ringTC0        = 1
	ringTC1        = 2
	ringTC2        = 3
	ringTTau       = 4
	ringTPi        = 5
	ringTXof       = 6
)

// RingMember is one hpks-stern public key: Seed is n/8 bytes, Syndrome the
// n/2-bit syndrome as n/16 big-endian bytes.
type RingMember struct {
	Seed     []byte
	Syndrome []byte
}

// SternSyndromeBE is a syndrome *big.Int as the ring's n/16 big-endian bytes.
func SternSyndromeBE(syn *big.Int, n int) []byte {
	out := make([]byte, n/16)
	syn.FillBytes(out)
	return out
}

func ringH(tag byte, items ...[]byte) []byte {
	buf := []byte{tag}
	for _, it := range items {
		buf = append(buf, it...)
	}
	return Hfscx256DS(ringDS, buf, nil)
}

func ringNOk(n int) bool {
	return n == 32 || n == 64 || n == 128 || n == 256 || (n > 256 && n%256 == 0 && n <= SternLongN)
}

type sternRing struct {
	n, k, nb, sb, kb, vlen int
	enc                    []byte   // canonical members, seed || syndrome each
	syns                   [][]byte // canonical syndromes
	H                      [][][]byte
	pos                    []int // caller's index -> canonical index
}

func newSternRing(ring []RingMember, n int) (*sternRing, error) {
	k := len(ring)
	if !ringNOk(n) {
		return nil, fmt.Errorf("hpks-ring: n = %d is not a Stern-F width", n)
	}
	if k < 1 || k > RingMaxMembers {
		return nil, fmt.Errorf("hpks-ring: ring has %d members (expected 1..%d)", k, RingMaxMembers)
	}
	R := &sternRing{n: n, k: k, nb: n / 8, sb: n / 16, kb: (k + 7) / 8}
	R.vlen = k*R.nb + R.kb
	encs := make([][]byte, k)
	for i, m := range ring {
		if len(m.Seed) != R.nb || len(m.Syndrome) != R.sb {
			return nil, fmt.Errorf("hpks-ring: a ring member is not an n-bit Stern-F key")
		}
		encs[i] = append(append([]byte{}, m.Seed...), m.Syndrome...)
	}
	ord := make([]int, k)
	for i := range ord {
		ord[i] = i
	}
	sort.SliceStable(ord, func(a, b int) bool { return bytes.Compare(encs[ord[a]], encs[ord[b]]) < 0 })
	R.pos = make([]int, k)
	R.syns = make([][]byte, k)
	R.H = make([][][]byte, k)
	for i, o := range ord {
		if i > 0 && bytes.Equal(encs[o], encs[ord[i-1]]) {
			return nil, fmt.Errorf("hpks-ring: the ring lists a member twice")
		}
		R.pos[o] = i
		R.enc = append(R.enc, encs[o]...)
		R.syns[i] = encs[o][R.nb:]
		seed := encs[o][:R.nb]
		if n > 256 {
			R.H[i] = SternLBuildH(seed)
		} else {
			rows := SternBuildH(NewFromBytes(seed, 0, n))
			R.H[i] = make([][]byte, len(rows))
			for r, row := range rows {
				R.H[i][r] = row.Bytes()
			}
		}
	}
	return R, nil
}

func (R *sternRing) syn(i int, x []byte) []byte {
	out := make([]byte, R.sb)
	for row, h := range R.H[i] {
		p := 0
		for b := range h {
			p ^= bits.OnesCount8(h[b] & x[b])
		}
		if p&1 == 1 {
			out[R.sb-1-row/8] |= 1 << uint(row%8)
		}
	}
	return out
}

func (R *sternRing) indBit(v []byte, i int) byte {
	return (v[R.k*R.nb+R.kb-1-i/8] >> uint(i%8)) & 1
}

func (R *sternRing) htilde(v []byte) []byte {
	out := make([]byte, 0, R.k*R.sb)
	for i := 0; i < R.k; i++ {
		s := R.syn(i, v[i*R.nb:(i+1)*R.nb])
		if R.indBit(v, i) == 1 {
			for b := range s {
				s[b] ^= R.syns[i][b]
			}
		}
		out = append(out, s...)
	}
	return out
}

func (R *sternRing) perms(piSeed []byte) ([]int, [][]int) {
	tau := SternGenPerm(NewFromBytes(ringH(ringTTau, piSeed), 0, 256), R.k)
	pis := make([][]int, R.k)
	for i := range pis {
		pis[i] = SternGenPerm(NewFromBytes(ringH(ringTPi, piSeed, []byte{byte(i >> 8), byte(i)}), 0, 256), R.n)
	}
	return tau, pis
}

func (R *sternRing) apply(tau []int, pis [][]int, v []byte) []byte {
	out := make([]byte, R.vlen)
	for i := 0; i < R.k; i++ {
		copy(out[tau[i]*R.nb:], sternLApplyPerm(pis[i], v[i*R.nb:(i+1)*R.nb]))
		if R.indBit(v, i) == 1 {
			out[R.k*R.nb+R.kb-1-tau[i]/8] |= 1 << uint(tau[i]%8)
		}
	}
	return out
}

func (R *sternRing) indCanonical(v []byte) bool {
	top := 8*R.kb - R.k
	return top == 0 || v[R.k*R.nb]>>uint(8-top) == 0
}

func (R *sternRing) inS(u, v []byte) bool {
	p, count := -1, 0
	for i := 0; i < R.k; i++ {
		if R.indBit(u, i)^R.indBit(v, i) == 1 {
			p, count = i, count+1
		}
	}
	if count != 1 {
		return false
	}
	t := sternT(R.n)
	if R.n > 256 {
		t = R.n / 16
	}
	for i := 0; i < R.k; i++ {
		w := 0
		for b := i * R.nb; b < (i+1)*R.nb; b++ {
			w += bits.OnesCount8(u[b] ^ v[b])
		}
		if (i == p && w != t) || (i != p && w != 0) {
			return false
		}
	}
	return true
}

func ringChallenges(D []byte, rounds int) []int {
	out := make([]int, 0, rounds)
	for ctr := uint32(0); len(out) < rounds; ctr++ {
		for _, b := range ringH(ringTXof, D, []byte{byte(ctr >> 24), byte(ctr >> 16), byte(ctr >> 8), byte(ctr)}) {
			if b != 255 {
				out = append(out, int(b%3))
				if len(out) == rounds {
					break
				}
			}
		}
	}
	return out
}

func (R *sternRing) digest(rounds int, msg []byte, commits []byte) []byte {
	hdr := []byte{ringVersion, byte(R.n >> 8), byte(R.n), byte(R.k >> 8), byte(R.k), byte(rounds >> 8), byte(rounds)}
	return ringH(ringTCh, hdr, msg, R.enc, commits)
}

func ringBE32(p []byte) uint32 {
	return uint32(p[0])<<24 | uint32(p[1])<<16 | uint32(p[2])<<8 | uint32(p[3])
}

// ringChallengesG: the expander runs over seed(D, g), not D (TODO #500).
func ringChallengesG(D []byte, g uint32, rounds int) []int {
	return ringChallenges(SternGrindSeed(D, g), rounds)
}

// HpksSternRingChallenges is the challenge trit of each round, from the
// signature's digest D and grinding counter (its first 36 bytes).
func HpksSternRingChallenges(sig []byte, rounds int) []int {
	return ringChallengesG(sig[:32], ringBE32(sig[32:36]), rounds)
}

// HpksSternRingSigLen is the byte length of a ring signature with digest D and
// grinding counter g: D, the 4-byte counter, then per round the unopened
// commitment and the opening.
func HpksSternRingSigLen(D []byte, g uint32, k, n, rounds int) int {
	vlen := k*(n/8) + (k+7)/8
	l := 36
	for _, b := range ringChallengesG(D, g, rounds) {
		if b == 0 {
			l += 96 + 2*vlen
		} else {
			l += 96 + vlen
		}
	}
	return l
}

// HpksSternRingSign ring-signs the 32-byte msg as ring[j] (secret e, n/8 bytes);
// the ring may be in any order.  The signature is D, then per round the
// unopened commitment and the opening (after D, the 4-byte grinding counter).
func HpksSternRingSign(msg, e []byte, j int, ring []RingMember, n, rounds int) ([]byte, error) {
	if len(msg) != 32 {
		return nil, fmt.Errorf("hpks-ring: the message is a 256-bit digest")
	}
	if rounds < 1 || rounds > 0xFFFF {
		return nil, fmt.Errorf("hpks-ring: rounds out of range")
	}
	R, err := newSternRing(ring, n)
	if err != nil {
		return nil, err
	}
	if j < 0 || j >= R.k {
		return nil, fmt.Errorf("hpks-ring: signer index out of range")
	}
	jj := R.pos[j]
	t := sternT(n)
	if n > 256 {
		t = n / 16
	}
	if len(e) != R.nb || sternLPopcount(e) != t || !bytes.Equal(R.syn(jj, e), R.syns[jj]) {
		return nil, fmt.Errorf("hpks-ring: the secret key is not ring member j's")
	}
	z := make([]byte, R.vlen)
	copy(z[jj*R.nb:], e)
	z[R.k*R.nb+R.kb-1-jj/8] |= 1 << uint(jj%8)
	top := 8*R.kb - R.k
	type st struct{ r, y, u, v, ps, s1, s2 []byte }
	states := make([]st, rounds)
	commits := make([]byte, 0, 96*rounds)
	for i := range states {
		buf := make([]byte, R.vlen+96)
		if _, err := rand.Read(buf); err != nil {
			log.Fatalf("hpks-ring: rand.Read: %s", err)
		}
		r := buf[:R.vlen]
		if top > 0 {
			r[R.k*R.nb] &= 0xFF >> uint(top)
		}
		s := st{r: r, ps: buf[R.vlen : R.vlen+32], s1: buf[R.vlen+32 : R.vlen+64], s2: buf[R.vlen+64:]}
		s.y = sternLXor(r, z)
		tau, pis := R.perms(s.ps)
		s.u, s.v = R.apply(tau, pis, s.r), R.apply(tau, pis, s.y)
		commits = append(commits, ringH(ringTC0, s.ps, R.htilde(s.r))...)
		commits = append(commits, ringH(ringTC1, s.s1, s.u)...)
		commits = append(commits, ringH(ringTC2, s.s2, s.v)...)
		states[i] = s
	}
	D := R.digest(rounds, msg, commits)
	g := SternGrind(D) // TODO #500
	sig := append([]byte{}, D...)
	sig = append(sig, byte(g>>24), byte(g>>16), byte(g>>8), byte(g))
	for i, b := range ringChallengesG(D, g, rounds) {
		s, c := states[i], commits[96*i:96*i+96]
		switch b {
		case 0:
			sig = append(sig, c[:32]...)
			sig = append(append(append(append(sig, s.s1...), s.s2...), s.u...), s.v...)
		case 1:
			sig = append(append(append(append(sig, c[64:]...), s.ps...), s.s1...), s.r...)
		default:
			sig = append(append(append(append(sig, c[32:64]...), s.ps...), s.s2...), s.y...)
		}
	}
	return sig, nil
}

// HpksSternRingVerify reports whether sig is a ring signature on the 32-byte
// msg by some member of ring (any order) at width n and this round count.
func HpksSternRingVerify(msg, sig []byte, ring []RingMember, n, rounds int) bool {
	if len(msg) != 32 || rounds < 1 || rounds > 0xFFFF || len(sig) < 36 {
		return false
	}
	D, g := sig[:32], ringBE32(sig[32:36])
	if !SternGrindOK(D, g) { // TODO #500: the work first
		return false
	}
	R, err := newSternRing(ring, n)
	if err != nil {
		return false
	}
	if len(sig) != HpksSternRingSigLen(D, g, R.k, n, rounds) {
		return false
	}
	vl, pos := R.vlen, 36
	commits := make([]byte, 0, 96*rounds)
	for _, b := range ringChallengesG(D, g, rounds) {
		un, a, c, w := sig[pos:pos+32], sig[pos+32:pos+64], sig[pos+64:pos+96], sig[pos+96:pos+96+vl]
		if b == 0 {
			w2 := sig[pos+96+vl : pos+96+2*vl]
			if !R.indCanonical(w) || !R.indCanonical(w2) || !R.inS(w, w2) {
				return false
			}
			commits = append(append(append(commits, un...), ringH(ringTC1, a, w)...), ringH(ringTC2, c, w2)...)
			pos += 96 + 2*vl
			continue
		}
		if !R.indCanonical(w) {
			return false
		}
		tau, pis := R.perms(a)
		c0 := ringH(ringTC0, a, R.htilde(w))
		pw := R.apply(tau, pis, w)
		if b == 1 {
			commits = append(append(append(commits, c0...), ringH(ringTC1, c, pw)...), un...)
		} else {
			commits = append(append(append(commits, c0...), un...), ringH(ringTC2, c, pw)...)
		}
		pos += 96 + vl
	}
	return bytes.Equal(R.digest(rounds, msg, commits), D)
}
// ---------------------------------------------------------------------------
// ZKP-RNL: Ring-LWR Σ-protocol (Lyubashevsky-style, Fiat-Shamir compiled)
// SecurityProofs-7.md §11.10.2
// ---------------------------------------------------------------------------

const sigmaMaxAttempts = 1000

// ZkpRnlParams returns (gamma, t) for the Ring-LWR Σ-protocol at bit-width n.
// The ladder is C's sigma_params, Python's _SIGMA_T and Java's: t = 4, 8, 12, 16
// at n <= 32, 64, 128 and above.  Go returned 16 for every n > 32, so at n = 64
// and 128 its proofs and the other three's did not verify against each other
// (TODO #383 stage 4; no test ran rnl-sigma below the default ring before).
func ZkpRnlParams(n int) (gamma, t int) {
	switch {
	case n <= 32:
		return 4096, 4
	case n <= 64:
		return 8192, 8
	case n <= 128:
		return 8192, 12
	}
	return 8192, 16
}

// sigmaPolyBytes serializes a polynomial (possibly signed) to bytes for hashing (4 B/coeff).
func sigmaPolyBytes(poly []int) []byte {
	out := make([]byte, len(poly)*4)
	for i, c := range poly {
		v := uint32(c) // two's complement handles negative
		out[4*i+0] = byte(v >> 24)
		out[4*i+1] = byte(v >> 16)
		out[4*i+2] = byte(v >> 8)
		out[4*i+3] = byte(v)
	}
	return out
}

// sigmaPolyMulN multiplies two polynomials in Z_q[x]/(x^n+1) using O(n²) schoolbook.
// Used for n<256 where NTT twiddles are not precomputed.
func sigmaPolyMulN(f, g []int, n, q int) []int {
	h := make([]int, n)
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			idx := i + j
			v := int64(f[i]) * int64(g[j])
			if idx >= n {
				idx -= n
				v = -v
			}
			h[idx] = int((int64(h[idx]) + v + int64(q)*int64(q)) % int64(q))
		}
	}
	return h
}

// sigmaChallenge derives a sparse ternary challenge polynomial from (m, C, w, msg).
// Returns a []int of length n in {0, 1, q-1} with exactly t nonzero entries.
func sigmaChallenge(mPoly, cPoly, wPoly []int, n, q, t int, msg []byte) []int {
	buf := make([]byte, 4)
	buf[0] = byte(n >> 24)
	buf[1] = byte(n >> 16)
	buf[2] = byte(n >> 8)
	buf[3] = byte(n)
	data := make([]byte, 0, 4+len(mPoly)*12+len(msg))
	data = append(data, buf...)
	data = append(data, sigmaPolyBytes(mPoly)...)
	data = append(data, sigmaPolyBytes(cPoly)...)
	data = append(data, sigmaPolyBytes(wPoly)...)
	data = append(data, msg...)
	seed := Hfscx256(data, nil)

	// Expand seed to t distinct positions
	positions := make([]int, 0, t)
	seen := make(map[int]bool, t)
	for idx := 0; len(positions) < t; idx++ {
		ext := Hfscx256(append(seed, append([]byte("pos"), []byte{byte(idx >> 24), byte(idx >> 16), byte(idx >> 8), byte(idx)}...)...), nil)
		v := (int(ext[0])<<24 | int(ext[1])<<16 | int(ext[2])<<8 | int(ext[3])) & 0x7FFFFFFF
		v = v % n
		if !seen[v] {
			seen[v] = true
			positions = append(positions, v)
		}
	}

	// Assign ±1 signs (stored as Z_q: +1 or q-1)
	out := make([]int, n)
	for k, pos := range positions {
		ext := Hfscx256(append(seed, append([]byte("sgn"), []byte{byte(k >> 24), byte(k >> 16), byte(k >> 8), byte(k)}...)...), nil)
		if ext[0]&1 == 0 {
			out[pos] = 1
		} else {
			out[pos] = q - 1
		}
	}
	return out
}

// RnlSigmaSign produces a ZKP-RNL Σ-protocol proof of knowledge of s s.t. C = round_p(m·s).
// Returns (wPoly, cPoly, zPoly). Returns error if rejection limit is exceeded.
func RnlSigmaSign(sPoly, mPoly, cPoly []int, n int, msg []byte) (w, c, z []int, err error) {
	q := RnlQ
	gamma, t := ZkpRnlParams(n)
	bound := gamma - t
	half := q / 2

	polyMul := func(f, g []int) []int {
		if n == 256 {
			return RnlPolyMul(f, g, q, n)
		}
		return sigmaPolyMulN(f, g, n, q)
	}

	// TODO #294: rejection-sample y, and do it exactly as herradura.h's
	// rnl_sigma_sign has always done -- 24-bit draws against
	// (1<<24) - (1<<24)%range -- rather than inventing a fourth correct
	// sampler.  Until v7.0.12 this was a raw `% rangeSz` over a 32-bit draw,
	// as Python's and Java's were, which is two defects in one expression.
	//
	// The BIAS is real but tiny and is not the sharp end: 2^32 mod 16385 = 16
	// at gamma = 8192, so 16 of 16385 residues were over-represented by a
	// relative 3.8e-06 (64 of 8193 and 1.9e-06 at gamma = 4096).  Nothing
	// could observe that, and nothing in the repo could observe the DIVERGENCE
	// either: y is local randomness that reaches no artifact, so no KAT, no
	// round-trip and no interop pair can see a sampler disagreement here.
	//
	// The 32-BIT DEFECT is the sharp end and it was Go's alone.  `int` is 32
	// bits on GOARCH=386/arm, so int(BigEndian.Uint32(buf)) went NEGATIVE for
	// any draw >= 2^31 -- half of them -- and Go's % truncates toward zero
	// keeping the sign: 0xffffffff gave y = -8193 and 0x80000000 gave
	// y = -8200, outside the valid [-8192, 8192].  A 24-bit draw is
	// non-negative in a 32-bit int, so adopting C's width removes the class
	// rather than patching this instance.
	//
	// Buffered per TODO #293: n coefficients per attempt, up to
	// sigmaMaxAttempts of them.  The buffer refills when short, so correctness
	// never depends on the slack being generous -- only the read count does.
	rangeSz := 2*gamma + 1
	thresh := (1 << 24) - (1<<24)%rangeSz
	buf := make([]byte, 3*(n+n/64+8))
	pos := len(buf)
	for attempt := 0; attempt < sigmaMaxAttempts; attempt++ {
		y := make([]int, n)
		for i := 0; i < n; {
			if pos+3 > len(buf) {
				if _, rerr := rand.Read(buf); rerr != nil {
					return nil, nil, nil, rerr
				}
				pos = 0
			}
			v := int(buf[pos])<<16 | int(buf[pos+1])<<8 | int(buf[pos+2])
			pos += 3
			if v < thresh {
				y[i] = v%rangeSz - gamma
				i++
			}
		}
		yQ := make([]int, n)
		for i, yi := range y {
			yQ[i] = ((yi % q) + q) % q
		}
		my := polyMul(mPoly, yQ)
		wLocal := make([]int, n)
		for i, c := range my {
			if c > half {
				wLocal[i] = c - q
			} else {
				wLocal[i] = c
			}
		}
		cLocal := sigmaChallenge(mPoly, cPoly, wLocal, n, q, t, msg)
		cs := polyMul(cLocal, sPoly)
		csC := make([]int, n)
		for i, x := range cs {
			if x > half {
				csC[i] = x - q
			} else {
				csC[i] = x
			}
		}
		zLocal := make([]int, n)
		ok := true
		for i := range zLocal {
			zLocal[i] = y[i] + csC[i]
			if zLocal[i] > bound || zLocal[i] < -bound {
				ok = false
				break
			}
		}
		if ok {
			return wLocal, cLocal, zLocal, nil
		}
	}
	return nil, nil, nil, fmt.Errorf("RnlSigmaSign: rejection sampling limit (%d) reached", sigmaMaxAttempts)
}

// RnlSigmaVerify verifies a ZKP-RNL Σ-protocol proof (w, c, z) for statement (m, C, msg).
func RnlSigmaVerify(mPoly, cpoly []int, n int, msg []byte, wPoly, cPoly, zPoly []int) bool {
	q := RnlQ
	p := RnlP
	gamma, t := ZkpRnlParams(n)
	bound := gamma - t
	slack := t * (q/(2*p) + 1)
	half := q / 2

	polyMul := func(f, g []int) []int {
		if n == 256 {
			return RnlPolyMul(f, g, q, n)
		}
		return sigmaPolyMulN(f, g, n, q)
	}

	// (1) infinity-norm bound
	for _, zi := range zPoly {
		if zi > bound || zi < -bound {
			return false
		}
	}
	// (2) Fiat-Shamir consistency
	cRecomputed := sigmaChallenge(mPoly, cpoly, wPoly, n, q, t, msg)
	for i := range cRecomputed {
		if cRecomputed[i] != cPoly[i] {
			return false
		}
	}
	// (3) rounding slack: ||m·z − w − c·lift(C)||∞ ≤ slack
	zQ := make([]int, n)
	for i, zi := range zPoly {
		zQ[i] = ((zi % q) + q) % q
	}
	mz := polyMul(mPoly, zQ)
	lift := RnlLift(cpoly, p, q)
	ct := polyMul(cPoly, lift)
	wQ := make([]int, n)
	for i, wi := range wPoly {
		wQ[i] = ((wi % q) + q) % q
	}
	for i := range mz {
		d := ((mz[i]-ct[i]-wQ[i])%q + q) % q
		dc := d
		if dc > half {
			dc = dc - q
		}
		if dc > slack || dc < -slack {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// ZKP-NL: NL-FSCX ZKBoo (MPC-in-the-head, 3-party Boolean circuit)
// SecurityProofs-7.md §11.10.3
// ---------------------------------------------------------------------------

const (
	ZkpNlDefaultN   = 8
	ZkpNlDemoRounds = 4
	ZkpNlProdRounds = 219
	// 64, matching C's ZKP_NL_MAX_N, Python's _ZKP_NL_MAX_N and Java's
	// ZkpNl.MAX_N.  It was 32 until TODO #279, and that was a TYPE limit
	// rather than a policy: the shares below were uint32, so a wider
	// statement could not be represented and the decoders rejected one the
	// other three CLIs produce.  Widening them to uint64 removes the limit;
	// nothing on the wire moves, because every ZKP-NL field is written
	// nb = ceil(n/8) bytes wide rather than at a fixed four.
	ZkpNlMaxN       = 64
	// Upper bound on a ZKP round count read off the wire.  It sizes an
	// allocation, and a count of zero makes the per-round verification
	// loop vacuous (TODO #275), so both ends are enforced.
	ZkpNlMaxRounds  = 4096
	// HCRED's width is a runtime argument here and in Python but a
	// compile-time 256 in C and Java, so 256 is the widest any reader takes.
	HcredMaxN       = 256
)

// ZkpNlRound holds one round of a ZKBoo proof.
type ZkpNlRound struct {
	Com0, Com1, Com2 [32]byte
	E                int
	ViewP1, ViewP2   []byte
}

// zkpNlMask is the low-n-bit mask.  Written with an explicit n >= 64 branch
// rather than as (1 << n) - 1 because n = ZkpNlMaxN = 64 is exactly the width
// TODO #279 raised the cap to reach, and a 64-bit shift of a uint64 is 0 --
// the mask would come out right by accident, which is not a property to leave
// a reader to rediscover.
func zkpNlMask(n int) uint64 {
	if n >= 64 {
		return ^uint64(0)
	}
	return (uint64(1) << uint(n)) - 1
}

func zkpNlRol(x uint64, r, n int) uint64 {
	r = ((r % n) + n) % n
	if r == 0 {
		return x
	}
	return ((x << uint(r)) | (x >> uint(n-r))) & zkpNlMask(n)
}

func zkpNlH(parts ...[]byte) []byte {
	var buf []byte
	for _, p := range parts {
		buf = append(buf, p...)
	}
	return Hfscx256(buf, nil)
}

func zkpNlPrgBit(tape []byte, gateID int) int {
	gidBuf := []byte{byte(gateID >> 24), byte(gateID >> 16), byte(gateID >> 8), byte(gateID)}
	h := zkpNlH(tape, gidBuf)
	return int(h[0] & 1)
}

// zkpNlEvalCircuit evaluates nl_fscx_v1(A, B) in 3-party ZKBoo decomposition.
// shares: XOR shares of A (A = s0^s1^s2), tapes: 3×32-byte tapes.
// Returns (outShares[3], gateViews[3][n-1]) where each gate view byte = ai|(ci<<1)|(andOut<<2).
func zkpNlEvalCircuit(shares [3]uint64, tapes [3][]byte, B uint64, n int) ([3]uint64, [3][]byte) {
	mask := zkpNlMask(n)
	carry := [3]uint64{} // current carry bits per party; starts at 0
	gateViews := [3][]byte{
		make([]byte, n-1),
		make([]byte, n-1),
		make([]byte, n-1),
	}

	for i := 0; i < n-1; i++ {
		var ai, ci, ri [3]int
		Bi := int((B >> uint(i)) & 1)
		for p := 0; p < 3; p++ {
			ai[p] = int((shares[p] >> uint(i)) & 1)
			ci[p] = int((carry[p] >> uint(i)) & 1)
			ri[p] = zkpNlPrgBit(tapes[p], i)
		}
		var andOut [3]int
		for p := 0; p < 3; p++ {
			p1 := (p + 1) % 3
			andOut[p] = (ai[p] & ci[p]) ^ (ai[p] & ci[p1]) ^ (ai[p1] & ci[p]) ^ ri[p] ^ ri[p1]
		}
		for p := 0; p < 3; p++ {
			gateViews[p][i] = byte(ai[p] | (ci[p] << 1) | (andOut[p] << 2))
		}
		// c_{i+1} = Bi*ai XOR andOut XOR Bi*ci
		for p := 0; p < 3; p++ {
			cNext := (Bi * ai[p]) ^ andOut[p] ^ (Bi * ci[p])
			if cNext == 1 {
				carry[p] |= 1 << uint(i+1)
			} else {
				carry[p] &^= 1 << uint(i+1)
			}
		}
	}

	// Sum shares: bit i of (A+B) mod 2^n = A_i XOR B_i XOR carry_i (linear)
	var sumShares [3]uint64
	for i := 0; i < n; i++ {
		Bi := uint64((B >> uint(i)) & 1)
		for p := 0; p < 3; p++ {
			bit := ((shares[p] >> uint(i)) & 1) ^ Bi ^ ((carry[p] >> uint(i)) & 1)
			sumShares[p] ^= bit << uint(i)
		}
	}

	// ROL_{n/4} (linear — apply identically to each share)
	var rotShares [3]uint64
	for p := 0; p < 3; p++ {
		rotShares[p] = zkpNlRol(sumShares[p], n/4, n)
	}

	// Linear part: fscx(A, B) with B constant
	Bconst := (B ^ zkpNlRol(B, 1, n) ^ zkpNlRol(B, n-1, n)) & mask
	var linShares [3]uint64
	for p := 0; p < 3; p++ {
		Aterms := (shares[p] ^ zkpNlRol(shares[p], 1, n) ^ zkpNlRol(shares[p], n-1, n)) & mask
		linShares[p] = Aterms
	}
	linShares[0] ^= Bconst // absorb public constant into party 0 only

	var outShares [3]uint64
	for p := 0; p < 3; p++ {
		outShares[p] = (linShares[p] ^ rotShares[p]) & mask
	}
	return outShares, gateViews
}

func zkpNlPackView(share uint64, tape []byte, outShare uint64, gateBytes []byte, n, nb int) []byte {
	buf := make([]byte, nb+32+nb+len(gateBytes))
	// share (nb bytes big-endian)
	for i := nb - 1; i >= 0; i-- {
		buf[i] = byte(share)
		share >>= 8
	}
	copy(buf[nb:nb+32], tape)
	// out_share (nb bytes big-endian)
	os := outShare
	for i := nb + 32 + nb - 1; i >= nb+32; i-- {
		buf[i] = byte(os)
		os >>= 8
	}
	copy(buf[nb+32+nb:], gateBytes)
	return buf
}

func zkpNlUnpackView(buf []byte, n, nb int) (share uint64, tape []byte, outShare uint64, gv []byte) {
	share = 0
	for i := 0; i < nb; i++ {
		share = (share << 8) | uint64(buf[i])
	}
	tape = buf[nb : nb+32]
	outShare = 0
	for i := nb + 32; i < nb+32+nb; i++ {
		outShare = (outShare << 8) | uint64(buf[i])
	}
	gv = buf[nb+32+nb:]
	return
}

// zkpNlF1 is nl_fscx_v1 at an arbitrary width n <= 64, over a machine word:
// the Go counterpart of herradura.h's zkp_nl_f1 and Java's
// ZkpNl.nlFscxV1General, ported rather than re-derived.
//
// It exists because ZKP-NL's default width is 8 and BITARRAY.md §2 puts the
// BitArray's floor at 16 — fscx reads the octet on both sides of every
// position and degenerates below two octets, which is why C has carried
// `#if KEYBYTES < 2 / #error` since v1.3 and why KAT/bitarray.json PINS
// nbits = 8 as E_WIDTH.  Before TODO #314 pass 3 this port built an 8-bit
// BitArray here, which the old representation allowed and the contract does
// not.  At n >= 16 this and NlFscxV1 are the same function; below it, only
// this one is defined.
func zkpNlF1(A, B uint64, n int) uint64 {
	mask := zkpNlMask(n)
	lin := (A ^ B ^ zkpNlRol(A, 1, n) ^ zkpNlRol(B, 1, n) ^
		zkpNlRol(A, n-1, n) ^ zkpNlRol(B, n-1, n)) & mask
	return (lin ^ zkpNlRol((A+B)&mask, n/4, n)) & mask
}

// ZkpNlKeygen generates (A private, B public, y = nl_fscx_v1(A,B) public).
func ZkpNlKeygen(n int) (A, B, y uint64, err error) {
	nb := (n + 7) / 8
	mask := zkpNlMask(n)
	buf := make([]byte, nb*2)
	if _, err = rand.Read(buf); err != nil {
		return
	}
	A = 0
	for i := 0; i < nb; i++ {
		A = (A << 8) | uint64(buf[i])
	}
	A &= mask
	B = 0
	for i := 0; i < nb; i++ {
		B = (B << 8) | uint64(buf[nb+i])
	}
	B &= mask
	y = zkpNlF1(A, B, n)
	return
}

// ZkpNlProve produces a ZKBoo proof that the prover knows A s.t. nl_fscx_v1(A, B) = y.
func ZkpNlProve(A, B, y uint64, n, rounds int, msg []byte) ([]ZkpNlRound, error) {
	mask := zkpNlMask(n)
	nb := (n + 7) / 8

	type roundData struct {
		coms      [3][32]byte
		shares    [3]uint64
		tapes     [3][]byte
		outShares [3]uint64
		gateViews [3][]byte
		views     [3][]byte
	}
	allData := make([]roundData, rounds)
	var comBlock, outBlock []byte

	buf := make([]byte, nb)
	for j := 0; j < rounds; j++ {
		var s [3]uint64
		for k := 0; k < 2; k++ {
			if _, err := rand.Read(buf); err != nil {
				return nil, err
			}
			s[k] = 0
			for i := 0; i < nb; i++ {
				s[k] = (s[k] << 8) | uint64(buf[i])
			}
			s[k] &= mask
		}
		s[2] = (A ^ s[0] ^ s[1]) & mask

		var tapes [3][]byte
		for k := 0; k < 3; k++ {
			tapes[k] = make([]byte, 32)
			if _, err := rand.Read(tapes[k]); err != nil {
				return nil, err
			}
		}

		outShares, gateViews := zkpNlEvalCircuit(s, tapes, B, n)

		var rd roundData
		rd.shares = s
		rd.tapes = tapes
		rd.outShares = outShares
		rd.gateViews = gateViews

		// Each commitment covers the party's WHOLE view (TODO #409).
		jBuf := []byte{byte(j >> 24), byte(j >> 16), byte(j >> 8), byte(j)}
		for p := 0; p < 3; p++ {
			rd.views[p] = zkpNlPackView(s[p], tapes[p], outShares[p], gateViews[p], n, nb)
			h := zkpNlH(jBuf, []byte{byte(p)}, rd.views[p])
			copy(rd.coms[p][:], h)
			comBlock = append(comBlock, h...)
			outBlock = append(outBlock, zkpNlBE(outShares[p], nb)...)
		}
		allData[j] = rd
	}

	// Fiat-Shamir challenge seed: all commitments, all three output shares of
	// every round, B, y, msg -- the ZKB++ transcript's order (TODO #409).
	chSeed := zkpNlH(comBlock, outBlock, zkpNlBE(B, nb), zkpNlBE(y, nb), msg)

	result := make([]ZkpNlRound, rounds)
	for j := 0; j < rounds; j++ {
		jBuf := []byte{byte(j >> 24), byte(j >> 16), byte(j >> 8), byte(j)}
		h := zkpNlH(chSeed, jBuf)
		e := int(h[0]) % 3
		p1 := (e + 1) % 3
		p2 := (e + 2) % 3

		rd := allData[j]
		result[j].Com0 = rd.coms[0]
		result[j].Com1 = rd.coms[1]
		result[j].Com2 = rd.coms[2]
		result[j].E = e
		result[j].ViewP1 = rd.views[p1]
		result[j].ViewP2 = rd.views[p2]
	}
	return result, nil
}

// zkpNlBE is v as nb big-endian bytes.
func zkpNlBE(v uint64, nb int) []byte {
	b := make([]byte, nb)
	for i := nb - 1; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
	return b
}

// ZkpNlVerify verifies a ZKBoo proof that prover knows A s.t. nl_fscx_v1(A, B) = y.
//
// TODO #409: before v19.0.0 this checked only bit 2 of p1's gate bytes and the
// two commitments, which covered the tape and output share alone; it never
// related the output shares to y, so a proof made from ANY A verified.  It now
// checks, per round: every gate byte of both revealed views exactly
// (a_i | c_i << 1 | ao_i << 2, nothing above), both output shares against the
// views, both commitments over the whole view; and, through the Fiat-Shamir
// seed, which binds all three output shares, that the hidden party's share is
// y ^ out_p1 ^ out_p2.
func ZkpNlVerify(B, y uint64, n, rounds int, msg []byte, proof []ZkpNlRound) bool {
	// Without this, rounds == 0 makes every loop below run zero times and the
	// function returns true for any message under any key (TODO #275).
	//
	// n is bounded only below.  ZkpNlMaxN is a WIRE bound and belongs in
	// decodeZkpNlProof, not here: imposing the wire limit on a library caller
	// broke the suite's own test [22], which proves ZKBoo at n = 64.  Until
	// TODO #279 that test ran on uint32 shares, so its n = 64 pass was
	// self-consistent and hollow -- A and B carried 32 significant bits at
	// both widths, and the mask came out all-ones by shift overflow.  The
	// shares are uint64 now, so n = 64 means 64 bits here as it does in the
	// other three languages.
	if n <= 0 || rounds <= 0 || rounds > ZkpNlMaxRounds || len(proof) != rounds {
		return false
	}
	nb := (n + 7) / 8
	mask := zkpNlMask(n)
	viewLen := 2*nb + 32 + (n - 1)

	var comBlock, outBlock []byte
	for j := range proof {
		r := &proof[j]
		e := r.E
		if e < 0 || e > 2 || len(r.ViewP1) != viewLen || len(r.ViewP2) != viewLen {
			return false
		}
		p1 := (e + 1) % 3
		p2 := (e + 2) % 3
		shareP1, tapeP1, outP1, gvP1 := zkpNlUnpackView(r.ViewP1, n, nb)
		shareP2, tapeP2, outP2, gvP2 := zkpNlUnpackView(r.ViewP2, n, nb)
		if (shareP1|shareP2|outP1|outP2)&^mask != 0 {
			return false
		}

		car1 := make([]int, n)
		car2 := make([]int, n)
		c1, c2 := 0, 0
		for i := 0; i < n-1; i++ {
			a1 := int((shareP1 >> uint(i)) & 1)
			a2 := int((shareP2 >> uint(i)) & 1)
			Bi := int((B >> uint(i)) & 1)
			r1 := zkpNlPrgBit(tapeP1, i)
			r2 := zkpNlPrgBit(tapeP2, i)
			and1 := (a1 & c1) ^ (a1 & c2) ^ (a2 & c1) ^ r1 ^ r2
			and2 := int((gvP2[i] >> 2) & 1)
			if gvP1[i] != byte(a1|c1<<1|and1<<2) || gvP2[i] != byte(a2|c2<<1|and2<<2) {
				return false
			}
			c1 = (Bi & a1) ^ and1 ^ (Bi & c1)
			c2 = (Bi & a2) ^ and2 ^ (Bi & c2)
			car1[i+1] = c1
			car2[i+1] = c2
		}
		if zkppOutShare(p1, shareP1, car1, B, n) != outP1 ||
			zkppOutShare(p2, shareP2, car2, B, n) != outP2 {
			return false
		}

		jBuf := []byte{byte(j >> 24), byte(j >> 16), byte(j >> 8), byte(j)}
		c1h := zkpNlH(jBuf, []byte{byte(p1)}, r.ViewP1)
		c2h := zkpNlH(jBuf, []byte{byte(p2)}, r.ViewP2)
		cp1, cp2 := r.comAt(p1), r.comAt(p2)
		if subtle.ConstantTimeCompare(c1h, cp1[:]) != 1 ||
			subtle.ConstantTimeCompare(c2h, cp2[:]) != 1 {
			return false
		}
		var outs [3]uint64
		outs[e] = (y ^ outP1 ^ outP2) & mask
		outs[p1] = outP1
		outs[p2] = outP2
		comBlock = append(comBlock, r.Com0[:]...)
		comBlock = append(comBlock, r.Com1[:]...)
		comBlock = append(comBlock, r.Com2[:]...)
		for p := 0; p < 3; p++ {
			outBlock = append(outBlock, zkpNlBE(outs[p], nb)...)
		}
	}

	chSeed := zkpNlH(comBlock, outBlock, zkpNlBE(B, nb), zkpNlBE(y, nb), msg)
	for j := range proof {
		jBuf := []byte{byte(j >> 24), byte(j >> 16), byte(j >> 8), byte(j)}
		if int(zkpNlH(chSeed, jBuf)[0])%3 != proof[j].E {
			return false
		}
	}
	return true
}

// comAt returns the commitment for party p (0, 1, or 2).
func (r *ZkpNlRound) comAt(p int) [32]byte {
	switch p {
	case 0:
		return r.Com0
	case 1:
		return r.Com1
	default:
		return r.Com2
	}
}

// ---------------------------------------------------------------------------
// ZKB++ compact encoding (Chase et al. 2017)
// ---------------------------------------------------------------------------

const zkppSeedBytes = 16

// ZkpNlPpRound holds one round of a ZKB++ proof.
type ZkpNlPpRound struct {
	ComE    [32]byte
	E       int
	OutE    []byte // nb bytes
	SeedP1  [zkppSeedBytes]byte
	SeedP2  [zkppSeedBytes]byte
	GatesP2 []byte // bit-packed AND-gate outputs of party p2
	Share2  []byte // party 2's offset share (nil when E == 2)
}

func zkppDerive(seed []byte, nb int) (share uint64, tape []byte) {
	h := zkpNlH(seed, []byte("share"))
	share = 0
	for i := 0; i < nb; i++ {
		share = (share << 8) | uint64(h[i])
	}
	tape = zkpNlH(seed, []byte("tape"))
	return
}

func zkppCommit(j, party int, seed []byte, share2Bytes []byte, gateBits []byte,
	outShare uint64, nb int) []byte {
	jBuf := []byte{byte(j >> 24), byte(j >> 16), byte(j >> 8), byte(j)}
	pBuf := []byte{byte(party)}
	osBuf := make([]byte, nb)
	v := outShare
	for i := nb - 1; i >= 0; i-- {
		osBuf[i] = byte(v)
		v >>= 8
	}
	return zkpNlH(jBuf, pBuf, seed, share2Bytes, gateBits, osBuf)
}

func zkppOutShare(party int, share uint64, carries []int, B uint64, n int) uint64 {
	mask := zkpNlMask(n)
	sumS := uint64(0)
	for i := 0; i < n; i++ {
		bit := int((share>>uint(i))&1) ^ int((B>>uint(i))&1) ^ carries[i]
		sumS ^= uint64(bit) << uint(i)
	}
	rot := zkpNlRol(sumS, n/4, n)
	lin := (share ^ zkpNlRol(share, 1, n) ^ zkpNlRol(share, n-1, n)) & mask
	if party == 0 {
		Bc := (B ^ zkpNlRol(B, 1, n) ^ zkpNlRol(B, n-1, n)) & mask
		lin ^= Bc
	}
	return (lin ^ rot) & mask
}

func zkppPackGateBits(gv []byte, nGates int) []byte {
	out := make([]byte, (nGates+7)/8)
	for k := 0; k < nGates; k++ {
		bit := int((gv[k] >> 2) & 1)
		out[k>>3] |= byte(bit << uint(k&7))
	}
	return out
}

func zkppGetGateBit(packed []byte, k int) int {
	return int((packed[k>>3] >> uint(k&7)) & 1)
}

// ZkpNlProvepp produces a ZKB++ proof that the prover knows A s.t. nl_fscx_v1(A, B) = y.
func ZkpNlProvepp(A, B, y uint64, n, rounds int, msg []byte) ([]ZkpNlPpRound, error) {
	mask := zkpNlMask(n)
	nb := (n + 7) / 8
	gatesLen := (n - 1 + 7) / 8
	if n <= 1 {
		gatesLen = 1
	}

	type roundData struct {
		seeds     [3][zkppSeedBytes]byte
		shares    [3]uint64
		tapes     [3][]byte
		outShares [3]uint64
		gateViews [3][]byte
		gateBits  [3][]byte
		s2Bytes   []byte
		coms      [3][]byte
	}
	allData := make([]roundData, rounds)
	var comBlock, outBlock []byte

	for j := 0; j < rounds; j++ {
		var rd roundData
		// Generate seeds
		for p := 0; p < 3; p++ {
			if _, err := rand.Read(rd.seeds[p][:]); err != nil {
				return nil, err
			}
		}
		s0, t0 := zkppDerive(rd.seeds[0][:], nb)
		s1, t1 := zkppDerive(rd.seeds[1][:], nb)
		s0 &= mask; s1 &= mask
		s2 := (A ^ s0 ^ s1) & mask
		t2 := zkpNlH(rd.seeds[2][:], []byte("tape"))
		rd.shares = [3]uint64{s0, s1, s2}
		rd.tapes  = [3][]byte{t0, t1, t2}

		outShares, gateViews := zkpNlEvalCircuit(rd.shares, rd.tapes, B, n)
		rd.outShares = outShares
		rd.gateViews = [3][]byte{gateViews[0], gateViews[1], gateViews[2]}

		for p := 0; p < 3; p++ {
			rd.gateBits[p] = zkppPackGateBits(gateViews[p], n-1)
		}

		rd.s2Bytes = make([]byte, nb)
		v := s2
		for i := nb - 1; i >= 0; i-- {
			rd.s2Bytes[i] = byte(v)
			v >>= 8
		}

		for p := 0; p < 3; p++ {
			var s2b []byte
			if p == 2 {
				s2b = rd.s2Bytes
			}
			h := zkppCommit(j, p, rd.seeds[p][:], s2b, rd.gateBits[p], outShares[p], nb)
			rd.coms[p] = h
			comBlock = append(comBlock, h...)
		}
		for p := 0; p < 3; p++ {
			osBuf := make([]byte, nb)
			v := outShares[p]
			for i := nb - 1; i >= 0; i-- {
				osBuf[i] = byte(v)
				v >>= 8
			}
			outBlock = append(outBlock, osBuf...)
		}
		allData[j] = rd
	}

	// Fiat-Shamir challenge
	nBuf := make([]byte, nb)
	v := B
	for i := nb - 1; i >= 0; i-- { nBuf[i] = byte(v); v >>= 8 }
	yBuf := make([]byte, nb)
	v = y
	for i := nb - 1; i >= 0; i-- { yBuf[i] = byte(v); v >>= 8 }
	chSeed := zkpNlH(comBlock, outBlock, nBuf, yBuf, msg)

	result := make([]ZkpNlPpRound, rounds)
	for j := 0; j < rounds; j++ {
		jBuf := []byte{byte(j >> 24), byte(j >> 16), byte(j >> 8), byte(j)}
		h := zkpNlH(chSeed, jBuf)
		e := int(h[0]) % 3
		p1 := (e + 1) % 3
		p2 := (e + 2) % 3
		rd := allData[j]

		result[j].E = e
		copy(result[j].ComE[:], rd.coms[e])

		result[j].OutE = make([]byte, nb)
		ov := rd.outShares[e]
		for i := nb - 1; i >= 0; i-- { result[j].OutE[i] = byte(ov); ov >>= 8 }

		copy(result[j].SeedP1[:], rd.seeds[p1][:])
		copy(result[j].SeedP2[:], rd.seeds[p2][:])
		result[j].GatesP2 = rd.gateBits[p2]
		_ = gatesLen
		if e != 2 {
			result[j].Share2 = rd.s2Bytes
		}
	}
	return result, nil
}

// ZkpNlVerifypp verifies a ZKB++ proof that the prover knows A s.t. nl_fscx_v1(A, B) = y.
func ZkpNlVerifypp(B, y uint64, n, rounds int, msg []byte, proof []ZkpNlPpRound) bool {
	if n <= 0 || n > ZkpNlMaxN || rounds <= 0 || rounds > ZkpNlMaxRounds || len(proof) != rounds {
		return false
	}
	mask := zkpNlMask(n)
	nb := (n + 7) / 8

	var comBlock, outBlock []byte

	osBufFrom := func(v uint64) []byte {
		b := make([]byte, nb)
		for i := nb - 1; i >= 0; i-- { b[i] = byte(v); v >>= 8 }
		return b
	}

	for j, r := range proof {
		e := r.E
		if e < 0 || e > 2 {
			return false
		}
		p1 := (e + 1) % 3
		p2 := (e + 2) % 3

		var shareP1, shareP2 uint64
		var tapeP1, tapeP2 []byte

		openParty := func(p int, seed []byte) (uint64, []byte) {
			if p == 2 {
				if r.Share2 == nil {
					return 0, nil
				}
				s := uint64(0)
				for _, b := range r.Share2 {
					s = (s << 8) | uint64(b)
				}
				return s & mask, zkpNlH(seed, []byte("tape"))
			}
			s, t := zkppDerive(seed, nb)
			return s & mask, t
		}

		var okP1, okP2 bool
		shareP1, tapeP1 = openParty(p1, r.SeedP1[:])
		shareP2, tapeP2 = openParty(p2, r.SeedP2[:])
		okP1 = (p1 != 2 || r.Share2 != nil)
		okP2 = (p2 != 2 || r.Share2 != nil)
		if !okP1 || !okP2 || tapeP1 == nil || tapeP2 == nil {
			return false
		}

		// Recompute p1's AND gates; track both carry chains
		gatesP2 := r.GatesP2
		nGates := n - 1
		if nGates < 0 {
			nGates = 0
		}
		if len(gatesP2) < (nGates+7)/8 {
			return false
		}
		gatesP1 := make([]byte, (nGates+7)/8)
		carriesP1 := make([]int, n+1)
		carriesP2 := make([]int, n+1)
		c1, c2 := 0, 0
		for i := 0; i < nGates; i++ {
			a1 := int((shareP1 >> uint(i)) & 1)
			a2 := int((shareP2 >> uint(i)) & 1)
			Bi := int((B >> uint(i)) & 1)
			r1 := zkpNlPrgBit(tapeP1, i)
			r2 := zkpNlPrgBit(tapeP2, i)
			andP1 := (a1 & c1) ^ (a1 & c2) ^ (a2 & c1) ^ r1 ^ r2
			gateP2Bit := zkppGetGateBit(gatesP2, i)
			gatesP1[i>>3] |= byte(andP1 << uint(i&7))
			c1 = (Bi*a1) ^ andP1 ^ (Bi*c1)
			c2 = (Bi*a2) ^ gateP2Bit ^ (Bi*c2)
			carriesP1[i+1] = c1
			carriesP2[i+1] = c2
		}

		outP1 := zkppOutShare(p1, shareP1, carriesP1, B, n)
		outP2 := zkppOutShare(p2, shareP2, carriesP2, B, n)
		outEVal := uint64(0)
		for _, b := range r.OutE {
			outEVal = (outEVal << 8) | uint64(b)
		}
		outEVal &= mask

		if ((outEVal ^ outP1 ^ outP2) & mask) != (y & mask) {
			return false
		}

		// Recompute opened commitments
		var s2b []byte
		if r.Share2 != nil {
			s2b = r.Share2
		}
		comP1 := zkppCommit(j, p1, r.SeedP1[:], func() []byte {
			if p1 == 2 { return s2b }; return nil
		}(), gatesP1, outP1, nb)
		comP2 := zkppCommit(j, p2, r.SeedP2[:], func() []byte {
			if p2 == 2 { return s2b }; return nil
		}(), gatesP2, outP2, nb)

		coms := [3][]byte{nil, nil, nil}
		coms[e] = r.ComE[:]
		coms[p1] = comP1
		coms[p2] = comP2
		outs := [3]uint64{0, 0, 0}
		outs[e] = outEVal; outs[p1] = outP1; outs[p2] = outP2

		for pp := 0; pp < 3; pp++ {
			comBlock = append(comBlock, coms[pp]...)
			outBlock = append(outBlock, osBufFrom(outs[pp])...)
		}
	}

	// Recompute Fiat-Shamir challenge
	nBuf := make([]byte, nb)
	v := B
	for i := nb - 1; i >= 0; i-- { nBuf[i] = byte(v); v >>= 8 }
	yBuf := make([]byte, nb)
	v = y
	for i := nb - 1; i >= 0; i-- { yBuf[i] = byte(v); v >>= 8 }
	chSeed := zkpNlH(comBlock, outBlock, nBuf, yBuf, msg)

	for j, r := range proof {
		jBuf := []byte{byte(j >> 24), byte(j >> 16), byte(j >> 8), byte(j)}
		h := zkpNlH(chSeed, jBuf)
		if int(h[0])%3 != r.E {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// 78.J — Cryptographic Accumulator (Merkle tree on HFSCX-256) (TODO #78.J)
//
// Domain separation follows RFC 6962: 0x00 prefix for leaves, 0x01 for nodes.
// ---------------------------------------------------------------------------

// HaccumLeaf returns HFSCX-256(0x00 || data).
func HaccumLeaf(data []byte) []byte {
	return Hfscx256(append([]byte{0x00}, data...), nil)
}

// HaccumNode returns HFSCX-256(0x01 || left || right).
func HaccumNode(left, right []byte) []byte {
	buf := make([]byte, 1+len(left)+len(right))
	buf[0] = 0x01
	copy(buf[1:], left)
	copy(buf[1+len(left):], right)
	return Hfscx256(buf, nil)
}

// HaccumRoot computes the Merkle root of leafHashes (each 32 bytes).
// Non-power-of-2 counts are padded with zero-hashes on the right.
func HaccumRoot(leafHashes [][]byte) []byte {
	n := len(leafHashes)
	if n == 0 {
		return make([]byte, 32)
	}
	sz := 1
	for sz < n {
		sz <<= 1
	}
	nodes := make([][]byte, sz)
	for i := 0; i < n; i++ {
		nodes[i] = append([]byte(nil), leafHashes[i]...)
	}
	for i := n; i < sz; i++ {
		nodes[i] = make([]byte, 32)
	}
	for sz > 1 {
		for i := 0; i < sz/2; i++ {
			nodes[i] = HaccumNode(nodes[2*i], nodes[2*i+1])
		}
		sz /= 2
	}
	return nodes[0]
}

// HaccumProve returns the sibling-hash proof path for leaf at idx.
func HaccumProve(leafHashes [][]byte, idx int) [][]byte {
	n := len(leafHashes)
	sz := 1
	for sz < n {
		sz <<= 1
	}
	nodes := make([][]byte, sz)
	for i := 0; i < n; i++ {
		nodes[i] = append([]byte(nil), leafHashes[i]...)
	}
	for i := n; i < sz; i++ {
		nodes[i] = make([]byte, 32)
	}
	var proof [][]byte
	cur := idx
	for sz > 1 {
		sib := cur ^ 1
		proof = append(proof, append([]byte(nil), nodes[sib]...))
		for i := 0; i < sz/2; i++ {
			nodes[i] = HaccumNode(nodes[2*i], nodes[2*i+1])
		}
		sz /= 2
		cur >>= 1
	}
	return proof
}

// HaccumVerify verifies a Merkle membership proof for leafHash at idx.
func HaccumVerify(root, leafHash []byte, proof [][]byte, idx int) bool {
	cur := append([]byte(nil), leafHash...)
	for _, sib := range proof {
		if idx%2 == 0 {
			cur = HaccumNode(cur, sib)
		} else {
			cur = HaccumNode(sib, cur)
		}
		idx >>= 1
	}
	return bytes.Equal(cur, root)
}

// ---------------------------------------------------------------------------
// 78.A — Format-Preserving Encryption (FPE) (TODO #78.A)
//
// B = HFSCX-256(key || ctx); C = NlFscxRevolveV2(P, B, IValue).
// Same (key, ctx, plaintext) → same ciphertext (deterministic / searchable).
// For IND-CPA include a per-record nonce in ctx.
// ---------------------------------------------------------------------------

// Domain-separation tags for the two subkey derivations (TODO #242). Until
// v4.0.0 both derived B as the bare HFSCX-256(key || tweak), which had two
// defects TODO #241 measured (SecurityProofs-7.md §11.24): no separation between
// the two primitives, so a 12-byte fpe context equal to twk's sector||bidx gave
// the identical subkey and each decrypted the other's output; and an unencoded
// key/tweak boundary, so (key=AB, ctx=C) and (key=A, ctx=BC) collided.
// Wire-format breaking; see MIGRATING.md §8.
const (
	fpeDS = 0x20
	twkDS = 0x21
	// ... the same, over NL-FSCX v3 (TODO #255).  Distinct tags, so the same
	// (key, tweak) never yields the same subkey for the v2 and v3 variants.
	fpeV3DS = 0x22
	twkV3DS = 0x23
)

// fpeTwkDeriveB is B = HFSCX-256-DS(ds, len(key)_be8 || key || tweak), rejected
// to a non-degenerate NL-FSCX v2 subkey. The rejection loop is defence in depth
// and effectively never taken: the degenerate class is ~2^-129 of the space and
// B is a hash output an attacker cannot steer without the key. Rehashing keeps
// the derivation deterministic and total.
func fpeTwkDeriveB(ds byte, key, tweak []byte) *BitArray {
	buf := make([]byte, 8+len(key)+len(tweak))
	binary.BigEndian.PutUint64(buf, uint64(len(key)))
	copy(buf[8:], key)
	copy(buf[8+len(key):], tweak)
	h := Hfscx256DS(ds, buf, nil)
	B := NewBitArray(256, new(big.Int).SetBytes(h))
	for !NlV2KeyIsValid(B) {
		h = Hfscx256DS(ds, h, nil)
		B = NewBitArray(256, new(big.Int).SetBytes(h))
	}
	return B
}

func fpeDeriveB(key, ctx []byte) *BitArray {
	// Note: never `append(key, ctx...)` here — append may write into the
	// caller's backing array when key has spare capacity, silently corrupting
	// the caller's key. fpeTwkDeriveB allocates its own buffer.
	return fpeTwkDeriveB(fpeDS, key, ctx)
}

// FpeEncrypt encrypts a 256-bit BitArray with key and context.
func FpeEncrypt(pt *BitArray, key, ctx []byte) *BitArray {
	return NlFscxRevolveV2(pt, fpeDeriveB(key, ctx), 192) // 192 = R_VALUE
}

// FpeDecrypt decrypts a 256-bit BitArray with key and context.
func FpeDecrypt(ct *BitArray, key, ctx []byte) *BitArray {
	return NlFscxRevolveV2Inv(ct, fpeDeriveB(key, ctx), 192)
}

// ---------------------------------------------------------------------------
// 78.B — Tweakable Wide-Block Cipher (TODO #78.B)
//
// B = HFSCX-256(key || sector_be64 || bidx_be32); C = NlFscxRevolveV2(P, B, IValue).
// Each block index within a sector gets a unique tweak, resolving the HSKE-NL-A2
// determinism limitation (TODO #12).
// ---------------------------------------------------------------------------

func twkDeriveB(key []byte, sector uint64, bidx uint32) *BitArray {
	tw := make([]byte, 12)
	binary.BigEndian.PutUint64(tw, sector)
	binary.BigEndian.PutUint32(tw[8:], bidx)
	return fpeTwkDeriveB(twkDS, key, tw)
}

// TwkEncrypt encrypts a 256-bit block with sector and block-index tweaks.
func TwkEncrypt(block *BitArray, key []byte, sector uint64, bidx uint32) *BitArray {
	return NlFscxRevolveV2(block, twkDeriveB(key, sector, bidx), 192)
}

// TwkDecrypt decrypts a 256-bit block with sector and block-index tweaks.
func TwkDecrypt(ct *BitArray, key []byte, sector uint64, bidx uint32) *BitArray {
	return NlFscxRevolveV2Inv(ct, twkDeriveB(key, sector, bidx), 192)
}

// ---------------------------------------------------------------------------
// 78.A / 78.B over NL-FSCX v3  (TODO #255)
//
// Same constructions, same shape, v3 in place of v2 at R3Value steps.
//
// NO REJECTION LOOP, deliberately.  fpeTwkDeriveB rehashes past v2's
// affine-degenerate subkeys; v3 has no such class at all (SecurityProofs-8.md
// 11.34.4), so a loop here would reject ~2^-129 of subkeys for a degeneracy the
// primitive does not have, while implying the rest had been screened for one
// that it does.  The derivation is a single hash.
// ---------------------------------------------------------------------------

func fpeTwkV3DeriveB(ds byte, key, tweak []byte) *BitArray {
	buf := make([]byte, 8+len(key)+len(tweak))
	binary.BigEndian.PutUint64(buf, uint64(len(key)))
	copy(buf[8:], key)
	copy(buf[8+len(key):], tweak)
	return NewBitArray(256, new(big.Int).SetBytes(Hfscx256DS(ds, buf, nil)))
}

// FpeV3Encrypt is FpeEncrypt over NL-FSCX v3.
func FpeV3Encrypt(pt *BitArray, key, ctx []byte) *BitArray {
	return NlFscxRevolveV3(pt, fpeTwkV3DeriveB(fpeV3DS, key, ctx), R3Value)
}

// FpeV3Decrypt is the inverse of FpeV3Encrypt.
func FpeV3Decrypt(ct *BitArray, key, ctx []byte) *BitArray {
	return NlFscxRevolveV3Inv(ct, fpeTwkV3DeriveB(fpeV3DS, key, ctx), R3Value)
}

func twkV3DeriveB(key []byte, sector uint64, bidx uint32) *BitArray {
	tw := make([]byte, 12)
	binary.BigEndian.PutUint64(tw, sector)
	binary.BigEndian.PutUint32(tw[8:], bidx)
	return fpeTwkV3DeriveB(twkV3DS, key, tw)
}

// TwkV3Encrypt is TwkEncrypt over NL-FSCX v3.
func TwkV3Encrypt(block *BitArray, key []byte, sector uint64, bidx uint32) *BitArray {
	return NlFscxRevolveV3(block, twkV3DeriveB(key, sector, bidx), R3Value)
}

// TwkV3Decrypt is the inverse of TwkV3Encrypt.
func TwkV3Decrypt(ct *BitArray, key []byte, sector uint64, bidx uint32) *BitArray {
	return NlFscxRevolveV3Inv(ct, twkV3DeriveB(key, sector, bidx), R3Value)
}

// ---------------------------------------------------------------------------
// 97 — HPKS-WOTS-F / HPKS-XMSS-F — Hash-based signatures (TODO #97/#102)
//
// Hash chain step: h(x) = NlFscxRevolveV1(ROL(x, n/8), x, n/4)
// Winternitz w=16: ℓ_msg=64 nibbles, ℓ_cs=3, ℓ=67 total chains.
// ---------------------------------------------------------------------------

const (
	WotsW     = 16
	WotsLog2W = 4
	// TODO #295: WotsLog2W used to be declared and read by nothing -- its
	// value appeared as the literals 4 and 0xF below, and this line's comment
	// spelled out the derivation instead of performing it.  Java's Wots.java
	// already wrote L1 = N / LOG2W; Go and C did not, so the constant named
	// the Winternitz digit width without governing it, in a parameter that
	// sets the signature's wire size.
	WotsL1 = 256 / WotsLog2W // 64
	WotsL2 = 3               // checksum digits base-16
	WotsL  = 67
)

// wotsH applies one hash-chain step: h(x) = NlFscxRevolveV1(ROL(x,n/8), x, 3n/4).
func wotsH(x *BitArray) *BitArray {
	n := x.Size()
	return NlFscxRevolveV1(x.RotateLeft(n/8), x, v1ModeSteps(n))
}

// wotsChain applies wotsH exactly steps times.
func wotsChain(x *BitArray, steps int) *BitArray {
	for i := 0; i < steps; i++ {
		x = wotsH(x)
	}
	return x
}

// wotsMsgToDigits encodes a 32-byte hash as WotsL base-16 digits with checksum.
func wotsMsgToDigits(msgHash []byte) []int {
	digits := make([]int, WotsL)
	for i := 0; i < WotsL1; i++ {
		digits[i] = int((msgHash[i/2] >> (WotsLog2W * uint(1-(i%2)))) & (WotsW - 1))
	}
	cs := 0
	for i := 0; i < WotsL1; i++ {
		cs += WotsW - 1 - digits[i]
	}
	for i := 0; i < WotsL2; i++ {
		digits[WotsL1+i] = (cs >> (WotsLog2W * uint(WotsL2-1-i))) & (WotsW - 1)
	}
	return digits
}

// wotsLeafSeed derives the WOTS SK for (leafIdx, chainIdx) from masterSeed.
func wotsLeafSeed(masterSeed []byte, leafIdx uint32, chainIdx uint16) *BitArray {
	buf := make([]byte, len(masterSeed)+6)
	copy(buf, masterSeed)
	buf[len(masterSeed)+0] = byte(leafIdx >> 24)
	buf[len(masterSeed)+1] = byte(leafIdx >> 16)
	buf[len(masterSeed)+2] = byte(leafIdx >> 8)
	buf[len(masterSeed)+3] = byte(leafIdx)
	buf[len(masterSeed)+4] = byte(chainIdx >> 8)
	buf[len(masterSeed)+5] = byte(chainIdx)
	h := Hfscx256(buf, nil)
	return NewBitArray(256, new(big.Int).SetBytes(h))
}

// HpksWotsKeygen generates (sk, pk) for one WOTS leaf — each WotsL BitArrays.
func HpksWotsKeygen(masterSeed []byte, leafIdx uint32) ([WotsL]*BitArray, [WotsL]*BitArray) {
	var sk, pk [WotsL]*BitArray
	for i := 0; i < WotsL; i++ {
		sk[i] = wotsLeafSeed(masterSeed, leafIdx, uint16(i))
		pk[i] = wotsChain(sk[i], WotsW-1)
	}
	return sk, pk
}

// HpksWotsSign returns sig[i] = h^(w-1-d_i)(sk[i]).
func HpksWotsSign(msg, masterSeed []byte, leafIdx uint32) [WotsL]*BitArray {
	msgHash := Hfscx256(msg, nil)
	digits := wotsMsgToDigits(msgHash)
	sk, _ := HpksWotsKeygen(masterSeed, leafIdx)
	var sig [WotsL]*BitArray
	for i := 0; i < WotsL; i++ {
		sig[i] = wotsChain(sk[i], WotsW-1-digits[i])
	}
	return sig
}

// HpksWotsRecoverPk recovers the WOTS public key from (msg, sig).
func HpksWotsRecoverPk(msg []byte, sig [WotsL]*BitArray) [WotsL]*BitArray {
	msgHash := Hfscx256(msg, nil)
	digits := wotsMsgToDigits(msgHash)
	var recovered [WotsL]*BitArray
	for i := 0; i < WotsL; i++ {
		recovered[i] = wotsChain(sig[i], digits[i])
	}
	return recovered
}

// HpksWotsVerify returns true iff h^{d_i}(sig[i]) == pk[i] for all i.
func HpksWotsVerify(msg []byte, sig, pk [WotsL]*BitArray) bool {
	recovered := HpksWotsRecoverPk(msg, sig)
	for i := 0; i < WotsL; i++ {
		if !recovered[i].Equal(pk[i]) {
			return false
		}
	}
	return true
}

// wotsPkBytes serialises a WOTS pk to a byte slice (WotsL * 32 bytes).
func wotsPkBytes(pk [WotsL]*BitArray) []byte {
	out := make([]byte, WotsL*32)
	for i := 0; i < WotsL; i++ {
		b := pk[i].Bytes()
		copy(out[i*32:], b)
	}
	return out
}

// HpksXmssKeypair holds the public root and the leaf-hash tree.
type HpksXmssKeypair struct {
	MasterSeed []byte
	Root       []byte   // 32-byte XMSS public key (Merkle root)
	LeafHashes [][]byte // 2^H leaf hashes for proof generation
}

// HpksXmssKeygen builds a 2^h-leaf Merkle tree from masterSeed.
func HpksXmssKeygen(masterSeed []byte, h int) *HpksXmssKeypair {
	num := 1 << h
	leafHashes := make([][]byte, num)
	for idx := 0; idx < num; idx++ {
		_, pk := HpksWotsKeygen(masterSeed, uint32(idx))
		leafHashes[idx] = HaccumLeaf(wotsPkBytes(pk))
	}
	return &HpksXmssKeypair{
		MasterSeed: masterSeed,
		Root:       HaccumRoot(leafHashes),
		LeafHashes: leafHashes,
	}
}

// HpksXmssSig holds an XMSS-F signature.
type HpksXmssSig struct {
	LeafIdx  int
	WotsSig  [WotsL]*BitArray
	AuthPath [][]byte
}

// HpksXmssSign signs msg at leafIdx using the pre-built keypair.
//
// leafIdx is bound-checked against len(kp.LeafHashes) here (TODO #262,
// CodeQL go/incorrect-integer-conversion alert #1): callers must not rely
// on an external guard, since the uint32(leafIdx) narrowing below would
// otherwise silently wrap an out-of-range int into an in-range,
// already-used leaf index — WOTS leaf reuse leaks the one-time private
// key, so this has to fail rather than sign.
func HpksXmssSign(msg []byte, kp *HpksXmssKeypair, leafIdx int) (*HpksXmssSig, error) {
	if leafIdx < 0 || leafIdx >= len(kp.LeafHashes) {
		return nil, fmt.Errorf("HpksXmssSign: leaf index %d out of range [0, %d)", leafIdx, len(kp.LeafHashes))
	}
	return &HpksXmssSig{
		LeafIdx:  leafIdx,
		WotsSig:  HpksWotsSign(msg, kp.MasterSeed, uint32(leafIdx)),
		AuthPath: HaccumProve(kp.LeafHashes, leafIdx),
	}, nil
}

// HpksXmssVerify verifies an XMSS-F signature against root.
func HpksXmssVerify(msg []byte, sig *HpksXmssSig, root []byte) bool {
	recovered := HpksWotsRecoverPk(msg, sig.WotsSig)
	leafHash := HaccumLeaf(wotsPkBytes(recovered))
	return HaccumVerify(root, leafHash, sig.AuthPath, sig.LeafIdx)
}

// ---------------------------------------------------------------------------
// 78.H — Masking-Friendly FSCX (Boolean masking via GF(2) linearity)
//
// FSCX(A⊕r, B, steps) ⊕ FSCX(r, 0, steps) = FSCX(A, B, steps)
// because M = I⊕ROL⊕ROR is GF(2)-linear.  The caller supplies the mask r;
// no secret bits of A appear in intermediate values.
// ---------------------------------------------------------------------------

// FscxRevolveMasked computes FscxRevolve(A, B, steps) without exposing A.
// mask must be a uniform random BitArray.
func FscxRevolveMasked(A, B, mask *BitArray, steps int) *BitArray {
	zero := NewBitArray(256, new(big.Int))
	am := A.Xor(mask)
	fm := FscxRevolve(am, B, steps)
	fz := FscxRevolve(mask, zero, steps)
	return fm.Xor(fz)
}

// HskeEncryptMasked encrypts pt with key using a fresh random mask.
// Returns (ciphertext, mask).  Caller should zero mask after use.
func HskeEncryptMasked(pt, key *BitArray) (*BitArray, *BitArray) {
	mask := NewRandBitArray(256)
	ct := FscxRevolveMasked(pt, key, mask, 64) // I_VALUE = 64
	return ct, mask
}

// HskeDecryptMasked decrypts ct with key using a fresh random mask.
func HskeDecryptMasked(ct, key *BitArray) (*BitArray, *BitArray) {
	mask := NewRandBitArray(256)
	pt := FscxRevolveMasked(ct, key, mask, 192) // R_VALUE = 192
	return pt, mask
}

// ---------------------------------------------------------------------------
// 78.C — Forward-Secret Unidirectional Ratchet
//
// state_{i+1} = NlFscxRevolveV1(state_i, RATCHET_DOMAIN, 1)
// msg_key_i   = Hfscx256(state_i || 0x01)
// ---------------------------------------------------------------------------

var ratchetDomain = func() *BitArray {
	d := []byte("NL-FSCX-RATCHET-V1\x00NL-FSCX-RATCHET-V")
	for len(d) < 32 {
		d = append(d, 0)
	}
	return NewBitArray(256, new(big.Int).SetBytes(d[:32]))
}()

// ── 80 — Oblivious PRF (OPRF) over GF(2^n)*  ─────────────────────────────────
// Protocol: 2HashDH — F(k, x) = GfPow(H(x), k)
//   Client blinds: alpha = H(x)^r  (r random, gcd(r, ord) == 1)
//   Server evals:  beta  = alpha^k
//   Client unblinds: F   = beta^{r^{-1} mod ord}

func oprfOrd(n int) *big.Int {
	return new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(n)), big.NewInt(1))
}

// oprfHashToField: HFSCX-256(data) as a non-zero element of GF(2^n).  Below
// 256 bits it is the digest's HIGH n bits (BITARRAY.md 4.4's truncation, the
// rule the Stern-F hash and HCRED's issuer message follow; TODO #385 -- it was
// the low n bits, which no CLI reached: every one ran the OPRF at 256 only).
func oprfHashToField(data []byte, n int) *big.Int {
	h := Hfscx256(data, nil)
	v := new(big.Int).SetBytes(h)
	v.Rsh(v, uint(256-n))
	if v.Sign() == 0 {
		v.SetInt64(1)
	}
	return v
}

// OprfKeygen returns a random OPRF server key in [2, 2^n-2].
//
// TODO #296: the draw is n/8 raw big-endian bytes masked with ord, which is
// what Python's oprf_keygen and Java's Oprf.keygen do.  It was
// rand.Int(rand.Reader, ord) -- a big.Int rejection over [0, ord) -- so the
// four ports had three different draw schemes for one scalar.  All were
// uniform over the accepted set; the point is that three consumption orders
// cannot be pinned against each other, which is the only check this class of
// randomness admits.  Note rand.Int could never return ord itself while a
// masked 32-byte draw can, so the explicit k < ord test now carries that case
// rather than the draw excluding it silently.
func OprfKeygen(n int) (*big.Int, error) {
	ord := oprfOrd(n)
	one := big.NewInt(1)
	buf := make([]byte, n/8)
	for {
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		k := new(big.Int).And(new(big.Int).SetBytes(buf), ord)
		if k.Cmp(one) > 0 && k.Cmp(ord) < 0 {
			return k, nil
		}
	}
}

// OprfBlind hashes x to GF(2^n)* and blinds with a random coprime scalar r.
// Returns (r, alpha) where alpha = H(x)^r.
func OprfBlind(x []byte, n int) (r, alpha *big.Int, err error) {
	ord := oprfOrd(n)
	hx := oprfHashToField(x, n)
	// TODO #296: n/8 raw big-endian bytes masked with ord, matching Python's
	// oprf_blind and Java's Oprf.blind; was rand.Int(rand.Reader, ord).  The
	// ModInverse test below is kept: it is exactly Python's and Java's
	// gcd(r, ord) == 1, and C's r * r^-1 == 1 mod ORD, by three spellings of
	// one predicate.
	one := big.NewInt(1)
	buf := make([]byte, n/8)
	for {
		if _, e := rand.Read(buf); e != nil {
			return nil, nil, e
		}
		rCand := new(big.Int).And(new(big.Int).SetBytes(buf), ord)
		if rCand.Cmp(one) <= 0 {
			continue
		}
		rInv := new(big.Int).ModInverse(rCand, ord)
		if rInv == nil {
			continue // gcd(r, ord) != 1
		}
		r = rCand
		alpha = gfPowBig(hx, r, n)
		return r, alpha, nil
	}
}

// OprfEval computes beta = alpha^k in GF(2^n)*.
func OprfEval(alpha, k *big.Int, n int) *big.Int {
	return gfPowBig(alpha, k, n)
}

// OprfUnblind recovers F(k, x) = beta^{r^{-1} mod ord}.
func OprfUnblind(beta, r *big.Int, n int) *big.Int {
	ord := oprfOrd(n)
	rInv := new(big.Int).ModInverse(r, ord)
	if rInv == nil {
		return big.NewInt(0) // should not happen if r came from OprfBlind
	}
	return gfPowBig(beta, rInv, n)
}

// OprfDirect computes F(k, x) = H(x)^k directly (server-only, not oblivious).
func OprfDirect(x []byte, k *big.Int, n int) *big.Int {
	hx := oprfHashToField(x, n)
	return gfPowBig(hx, k, n)
}

// ─────────────────────────────────────────────────────────────────────────────
// aPAKE: augmented PAKE using HKEX-RNL + ZKBoo (NL-FSCX) + OPRF  (TODO #80)
// ─────────────────────────────────────────────────────────────────────────────

const (
	HpakeZkpN   = 32 // ZKBoo witness width (demo; production: 256)
	HpakeRounds = 16 // ZKBoo rounds (demo; production: >= 219)
)

// HpakeRecord is the server-side user record produced by HpakeRegister.
// Stores the OPRF output (not the password), so a stolen database cannot be
// dictionary-attacked without also compromising the OPRF key.
type HpakeRecord struct {
	Salt [32]byte
	B    uint64
	Y    uint64
}

// hpakeDeriveZkpWitness returns the lower 32 bits of hfscx_256(oprfOut || "ZKP-A").
func hpakeDeriveZkpWitness(oprfOut []byte) uint64 {
	buf := make([]byte, len(oprfOut)+5)
	copy(buf, oprfOut)
	copy(buf[len(oprfOut):], "ZKP-A")
	h := Hfscx256(buf, nil)
	return (uint64(h[28]) << 24) | (uint64(h[29]) << 16) | (uint64(h[30]) << 8) | uint64(h[31])
}

// hpakeRnlKdf applies the HKEX-RNL session KDF to K_raw.
func hpakeRnlKdf(kRaw *BitArray) []byte {
	seed := RnlKdfSeed(kRaw)
	return NlFscxRevolveV1(seed, kRaw, kRaw.Size()/4).Bytes()
}

// hpakeContributoryKdf binds K_raw to per-session nonces contributed by both
// parties, the same TODO #89 hardening plain `kex --algo hkex-rnl` applies
// via rnlContributoryKDF (src/go/cli/herradura_cli.go): even if one side's
// RNG is weak or backdoored (weakening its blinding polynomial and thus
// K_raw), the other side's nonce still contributes independent entropy to
// the derived key. nA and nB must each be 32 bytes.
// final = HFSCX-256(K_raw || n_A || n_B).
func hpakeContributoryKdf(kRaw *BitArray, nA, nB []byte) []byte {
	payload := append(append(append([]byte(nil), kRaw.Bytes()...), nA...), nB...)
	return Hfscx256(payload, nil)
}

// HpakeRegister creates a server-side aPAKE record for the given password and
// n-bit OPRF key (TODO #385: n is the key's width; the OPRF output enters the
// witness derivation as n/8 bytes).
func HpakeRegister(password []byte, oprfKey *big.Int, n int) (*HpakeRecord, error) {
	rec := &HpakeRecord{}
	if _, err := rand.Read(rec.Salt[:]); err != nil {
		return nil, err
	}
	F := OprfDirect(password, oprfKey, n)
	fb := F.FillBytes(make([]byte, n/8))
	zkpA := hpakeDeriveZkpWitness(fb)

	bBuf := make([]byte, 4)
	if _, err := rand.Read(bBuf); err != nil {
		return nil, err
	}
	B := (uint64(bBuf[0]) << 24) | (uint64(bBuf[1]) << 16) | (uint64(bBuf[2]) << 8) | uint64(bBuf[3])

	aBA := NewBitArray(HpakeZkpN, new(big.Int).SetUint64(zkpA))
	bBA := NewBitArray(HpakeZkpN, new(big.Int).SetUint64(B))
	mask := zkpNlMask(HpakeZkpN)
	rec.B = B
	rec.Y = NlFscxV1(aBA, bBA).LowUint64() & mask
	return rec, nil
}

// HpakeLoginDemo runs the full aPAKE login on both sides (demonstration).
// Returns the 32-byte session key on success, or nil if the password does not match.
func HpakeLoginDemo(rec *HpakeRecord, password []byte, oprfKey *big.Int, oprfN int) ([]byte, error) {
	F := OprfDirect(password, oprfKey, oprfN)
	fb := F.FillBytes(make([]byte, oprfN/8))
	zkpA := hpakeDeriveZkpWitness(fb)

	mask := zkpNlMask(HpakeZkpN)
	aBA := NewBitArray(HpakeZkpN, new(big.Int).SetUint64(zkpA))
	bBA := NewBitArray(HpakeZkpN, new(big.Int).SetUint64(rec.B))
	if NlFscxV1(aBA, bBA).LowUint64()&mask != rec.Y {
		return nil, nil // wrong password
	}

	// Ephemeral HKEX-RNL with contributory nonces (n_A from client, n_B from
	// server) — TODO #89's RNG-hardening fix, applied here the same way
	// plain `kex --algo hkex-rnl` applies it.
	n := 256
	mBase := RnlMPoly(n)
	aRand := RnlRandPoly(n, RnlQ)
	mBlind := RnlPolyAdd(mBase, aRand, RnlQ)
	sC, CC := RnlKeygen(mBlind, n, RnlQ, RnlP)
	sS, CS := RnlKeygen(mBlind, n, RnlQ, RnlP)
	kRawC, hint := RnlAgree(sC, CS, RnlQ, RnlP, RnlPP, n, n, nil)
	kRawS, _ := RnlAgree(sS, CC, RnlQ, RnlP, RnlPP, n, n, hint)

	pakeNA := make([]byte, 32)
	pakeNB := make([]byte, 32)
	if _, err := rand.Read(pakeNA); err != nil {
		return nil, err
	}
	if _, err := rand.Read(pakeNB); err != nil {
		return nil, err
	}
	kKdfC := hpakeContributoryKdf(kRawC, pakeNA, pakeNB)
	kKdfS := hpakeContributoryKdf(kRawS, pakeNA, pakeNB)

	// ZKBoo: client proves knowledge of zkp_A bound to session channel
	authLbl := []byte("PAKE-AUTH-v1")
	authMsgC := append(append([]byte(nil), kKdfC...), authLbl...)
	authMsgS := append(append([]byte(nil), kKdfS...), authLbl...)
	proof, err := ZkpNlProve(zkpA, rec.B, rec.Y, HpakeZkpN, HpakeRounds, authMsgC)
	if err != nil {
		return nil, err
	}
	if !ZkpNlVerify(rec.B, rec.Y, HpakeZkpN, HpakeRounds, authMsgS, proof) {
		return nil, nil
	}

	// Session key: hfscx_256(kdf(K_kdf_c) || "PAKE-SESSION-v1")
	kKdfCBA := NewBitArray(256, new(big.Int).SetBytes(kKdfC))
	skInput := append(hpakeRnlKdf(kKdfCBA), []byte("PAKE-SESSION-v1")...)
	return Hfscx256(skInput, nil), nil
}

// RatchetInit derives an initial ratchet state from seed via Hfscx256(seed||0x02).
func RatchetInit(seed []byte) *BitArray {
	buf := append(append([]byte(nil), seed...), 0x02)
	h := Hfscx256(buf, nil)
	return NewBitArray(256, new(big.Int).SetBytes(h))
}

// RatchetAdvance returns (nextState, msgKey).
// Caller MUST zero the previous state immediately after this call.
func RatchetAdvance(state *BitArray) (*BitArray, []byte) {
	buf := append(state.Bytes(), 0x01)
	msgKey := Hfscx256(buf, nil)
	next := NlFscxRevolveV1(state, ratchetDomain, 1)
	return next, msgKey
}

// ---------------------------------------------------------------------------
// 98 — HPKS-T: Threshold / Aggregate Schnorr over GF(2^n)* (TODO #98)
//
// n-of-n MuSig2 (two nonces per signer, TODO #466) with HFSCX-256-DS challenge.
// μ_j = HFSCX-256(L || C_j_bytes) mod ord  (rogue-key binding)
// C_agg = Π C_j^{μ_j}
// Sign:   R1 = Π g^{k_j1};  R2 = Π g^{k_j2};  b = HpkstNonceCoeff(C_agg, R1, R2, msg);
//         R = R1 · R2^b;  e = HpksNlChallenge(R, msg);
//         s_j = (k_j1 + b·k_j2 − a_j·μ_j·e) mod ord;  s = Σ s_j mod ord
// Verify: g^s · C_agg^e == R
// ---------------------------------------------------------------------------

var hpkstOrd = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1)) // 2^256-1

const hpkstN = 256

func hpkstMuCoeff(lBytes []byte, cj *big.Int) *big.Int {
	cjB := make([]byte, 32)
	cj.FillBytes(cjB)
	buf := append(append([]byte(nil), lBytes...), cjB...)
	h := Hfscx256(buf, nil)
	mu := new(big.Int).SetBytes(h)
	mu.Mod(mu, hpkstOrd)
	if mu.Sign() == 0 {
		mu.SetInt64(1)
	}
	return mu
}

func hpkstBuildL(pubkeys []*big.Int) []byte {
	sorted := make([][]byte, len(pubkeys))
	for i, pk := range pubkeys {
		b := make([]byte, 32)
		pk.FillBytes(b)
		sorted[i] = b
	}
	for i := 1; i < len(sorted); i++ {
		for j := i; j > 0 && bytes.Compare(sorted[j-1], sorted[j]) > 0; j-- {
			sorted[j-1], sorted[j] = sorted[j], sorted[j-1]
		}
	}
	var out []byte
	for _, b := range sorted {
		out = append(out, b...)
	}
	return out
}

// HpkstAggregatePublickeys computes C_agg = Π C_j^{μ_j} and returns (C_agg, μ coefficients).
// pubkeys are GF elements (big.Int values).
func HpkstAggregatePublickeys(pubkeys []*big.Int) (*big.Int, []*big.Int) {
	lBytes := hpkstBuildL(pubkeys)
	coeffs := make([]*big.Int, len(pubkeys))
	for i, pk := range pubkeys {
		coeffs[i] = hpkstMuCoeff(lBytes, pk)
	}
	agg := big.NewInt(1)
	for i, pk := range pubkeys {
		pkMu := gfPowBig(pk, coeffs[i], hpkstN)
		agg = gfMulBig(agg, pkMu, hpkstN)
	}
	return agg, coeffs
}

// HpkstSign produces a threshold signature over msg.
// secrets and pubkeys are GF scalars and elements (big.Int).
// Returns (C_agg, R, s) as BitArrays for use with NlFscxRevolveV1.
func HpkstSign(secrets, pubkeys []*big.Int, msg []byte) (*big.Int, *big.Int, *big.Int) {
	n := len(secrets)
	gGen := big.NewInt(3)
	cAgg, coeffs := HpkstAggregatePublickeys(pubkeys)

	// TODO #466: two nonces per signer (MuSig2): k_j1 = nonces[2j], k_j2 = nonces[2j+1]
	nonces := make([]*big.Int, 2*n)
	for j := range nonces {
		k := make([]byte, 32)
		rand.Read(k) //nolint:errcheck
		nonces[j] = new(big.Int).SetBytes(k)
	}

	// R1 = Π g^{k_j1}, R2 = Π g^{k_j2}, b, R = R1 · R2^b
	R1, R2 := big.NewInt(1), big.NewInt(1)
	for j := 0; j < n; j++ {
		R1 = gfMulBig(R1, gfPowBig(gGen, nonces[2*j], hpkstN), hpkstN)
		R2 = gfMulBig(R2, gfPowBig(gGen, nonces[2*j+1], hpkstN), hpkstN)
	}
	msgBa := NewBitArray(256, new(big.Int).SetBytes(msg))
	bBig := HpkstNonceCoeff(NewBitArray(256, cAgg), NewBitArray(256, R1), NewBitArray(256, R2), msgBa).BigInt()
	R := gfMulBig(R1, gfPowBig(R2, bBig, hpkstN), hpkstN)

	// e = HpksNlChallenge(R, msg) = HFSCX-256-DS(0x30, R || msg) (TODO #348)
	RBa := NewBitArray(256, R)
	eBa := HpksNlChallenge(RBa, msgBa)
	eBig := new(big.Int).SetBytes(eBa.Bytes())

	// s = Σ (k_j1 + b·k_j2 - a_j·μ_j·e) mod ord
	sAcc := big.NewInt(0)
	for j := 0; j < n; j++ {
		ame := new(big.Int).Mul(secrets[j], coeffs[j])
		ame.Mul(ame, eBig)
		ame.Mod(ame, hpkstOrd)
		sj := new(big.Int).Mul(bBig, nonces[2*j+1])
		sj.Add(sj, nonces[2*j])
		sj.Sub(sj, ame)
		sj.Mod(sj, hpkstOrd)
		if sj.Sign() < 0 {
			sj.Add(sj, hpkstOrd)
		}
		sAcc.Add(sAcc, sj)
		sAcc.Mod(sAcc, hpkstOrd)
	}

	return cAgg, R, sAcc
}

// HpkstVerify checks g^s · C_agg^e == R.
func HpkstVerify(cAgg, R, s *big.Int, msg []byte) bool {
	gGen := big.NewInt(3)
	RBa := NewBitArray(256, R)
	msgBa := NewBitArray(256, new(big.Int).SetBytes(msg))
	eBa := HpksNlChallenge(RBa, msgBa)
	eBig := new(big.Int).SetBytes(eBa.Bytes())
	gs := gfPowBig(gGen, s, hpkstN)
	Ce := gfPowBig(cAgg, eBig, hpkstN)
	lhs := gfMulBig(gs, Ce, hpkstN)
	return lhs.Cmp(R) == 0
}

// ---------------------------------------------------------------------------
// HCRED — Hybrid Ring-LWR + Stern-F credential (TODO #128 Batch 4 port)
// SecurityProofs-7.md §11.10.8 (design), §11.10.9 (binding map φ), §11.10.10
// (implementation notes).  Byte-compatible with the Python suite: identical
// serialization (3 B/coeff), HFSCX-256 domains, tape expansion, and
// Fiat-Shamir challenge derivation.
//
// Single unified ZKBoo-(2,3) MPCitH circuit over Z_q proving, for ONE
// witness s ∈ {-1,0,1}^n:
//   s_i³ = s_i;  e = φ(s) internal (never opened);  Σe_i = W ≤ w_max;
//   integer syndrome row sums bit-decomposed via β (β² = β, β_{r,0} = y_r);
//   [m·s]_i − Σ 2^t δ_{i,t} = lift(C)_i − 16 with δ² = δ (Ring-LWR rounding,
//   relaxed to ||m·s − lift(C)||∞ ≤ 15).
// ---------------------------------------------------------------------------

const (
	HcredEpsBits = 5  // range bits per rounding error ε_i
	HcredEpsOff  = 16 // ε_i = Σ 2^t δ_{i,t} − 16 → ε ∈ [−16, 15]
)

// HcredParams returns (rows, rowBits, wMax) for HCRED at bit-width n.
func HcredParams(n int) (int, int, int) {
	rows := n / 2
	rowBits := bits.Len(uint(n)) // ceil(log2(n+1))
	wMax := int(float64(n)/4 + 4*math.Sqrt(float64(n)*3/16))
	return rows, rowBits, wMax
}

// HcredPhi returns the positive-support bitmap of a ternary polynomial:
// bit i is set iff sPoly[i] == 1 (coefficients mod q; −1 is q−1).
func HcredPhi(sPoly []int) *big.Int {
	e := new(big.Int)
	for i, c := range sPoly {
		if c == 1 {
			e.SetBit(e, i, 1)
		}
	}
	return e
}

// HcredUserKeygen returns (s, C, e=φ(s)) for enrolment.
// SCREENS THE WEIGHT, because the VERIFIER does and no prover did (TODO #335).
// HcredVerify rejects unless 1 <= W <= wMax, where W = popcount(phi(s)) and
// wMax = int(n/4 + 4 sigma) is a one-sided 4-sigma bound on Binomial(n, 1/4) --
// so an unscreened key whose weight landed in that tail produced an HONEST
// proof its own verifier refused, with no error anywhere.  The rate is exact
// arithmetic, not a sample: 2.6e-4 at n=32, 1.2e-4 at n=64, 6.5e-5 at n=256.
// All four ports enforced the window and none screened for it, which is why no
// cross-port check could see it.  Screening at KEYGEN follows QcMdpcKeygen's
// weak-key screen -- a credential key that cannot present is useless, so it is
// refused where it is made and the rate becomes ZERO rather than smaller.
func HcredUserKeygen(mPoly []int, n int) ([]int, []int, *big.Int) {
	_, _, wMax := HcredParams(n)
	for {
		s, c := RnlKeygen(mPoly, n, RnlQ, RnlP)
		e := HcredPhi(s)
		if w := bitCount(e); w >= 1 && w <= wMax {
			return s, c, e
		}
	}
}

// HcredSyndrome computes the credential code syndrome y = H·e^T mod 2.
func HcredSyndrome(seedH *BitArray, e *big.Int, n int) *big.Int {
	eBA := NewBitArray(n, e)
	return sternSyndromeH(SternBuildH(seedH), eBA)
}

func hcredSer(vec []int) []byte {
	out := make([]byte, 3*len(vec))
	for i, v := range vec {
		w := ((v % RnlQ) + RnlQ) % RnlQ
		out[3*i] = byte(w >> 16)
		out[3*i+1] = byte(w >> 8)
		out[3*i+2] = byte(w)
	}
	return out
}

// hcredTape is a counter-mode HFSCX-256 expander of uniform Z_q draws
// (17-bit windows, rejection-sampled) — mirrors the Python _HcredTape.
type hcredTape struct {
	seed []byte
	ctr  uint32
	buf  []byte
	pos  int
}

func (t *hcredTape) draw() int {
	for {
		if t.pos+3 > len(t.buf) {
			msg := make([]byte, 0, 10+len(t.seed)+4)
			msg = append(msg, []byte("HCRED-tape")...)
			msg = append(msg, t.seed...)
			msg = append(msg, byte(t.ctr>>24), byte(t.ctr>>16),
				byte(t.ctr>>8), byte(t.ctr))
			t.buf = Hfscx256(msg, nil)
			t.ctr++
			t.pos = 0
		}
		v := (int(t.buf[t.pos])<<16 | int(t.buf[t.pos+1])<<8 |
			int(t.buf[t.pos+2])) & 0x1FFFF
		t.pos += 3
		if v < RnlQ {
			return v
		}
	}
}

func (t *hcredTape) draws(k int) []int {
	out := make([]int, k)
	for i := range out {
		out[i] = t.draw()
	}
	return out
}

func hcredStmtHash(mPoly, cPoly []int, seedH *BitArray, y *big.Int,
	n int, msg []byte) []byte {
	rows := n / 2
	yb := make([]byte, (rows+7)/8)
	y.FillBytes(yb)
	buf := make([]byte, 0, 64)
	buf = append(buf, []byte("HCRED-stmt")...)
	buf = append(buf, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	buf = append(buf, hcredSer(mPoly)...)
	buf = append(buf, hcredSer(cPoly)...)
	buf = append(buf, seedH.Bytes()...)
	buf = append(buf, yb...)
	buf = append(buf, msg...)
	return Hfscx256(buf, nil)
}

// hcredWitness prepares (W, beta, delta); errors if s mismatches y or C.
func hcredWitness(sPoly, mPoly, cPoly []int, H []*BitArray, y *big.Int,
	n, rows, rowBits int) (int, []int, []int, error) {
	q, hq := RnlQ, RnlQ/2
	e := HcredPhi(sPoly)
	W := 0
	for i := 0; i < n; i++ {
		if e.Bit(i) == 1 {
			W++
		}
	}
	beta := make([]int, 0, rows*rowBits)
	for r := 0; r < rows; r++ {
		sr := CountBits(new(big.Int).And(H[r].BigInt(), e))
		if uint(sr&1) != y.Bit(r) {
			return 0, nil, nil, fmt.Errorf("hcred witness does not match syndrome y")
		}
		for t := 0; t < rowBits; t++ {
			beta = append(beta, (sr>>t)&1)
		}
	}
	ms := RnlPolyMul(mPoly, sPoly, q, n)
	lift := RnlLift(cPoly, RnlP, q)
	delta := make([]int, 0, n*HcredEpsBits)
	for i := 0; i < n; i++ {
		d := ((ms[i]-lift[i])%q + q) % q
		if d > hq {
			d -= q
		}
		v := d + HcredEpsOff
		if v < 0 || v >= (1<<HcredEpsBits) {
			return 0, nil, nil, fmt.Errorf("hcred witness does not match public key C")
		}
		for t := 0; t < HcredEpsBits; t++ {
			delta = append(delta, (v>>t)&1)
		}
	}
	return W, beta, delta, nil
}

// HcredOuts holds the three parties' cleartext output-share vectors.
type HcredOuts struct {
	Ter, Bit, Del [3][]int
	Wsh           [3]int
	S, Y, Rnd     [3][]int
}

// HcredRound is one MPCitH repetition of an HCRED proof.
type HcredRound struct {
	Coms             [3][]byte
	Outs             HcredOuts
	SeedC, SeedC1    []byte
	A1, B1, G1, H1   []int
	AuxS, AuxB, AuxD []int // non-nil only when party 2 is opened
}

// HcredProof is a credential-presentation proof.
type HcredProof struct {
	W      int
	Rounds []HcredRound
}

func hcredOutputs(shS, shB, shD, a, b, g, h [3][]int, mPoly []int,
	H []*BitArray, n, rows, rowBits int) HcredOuts {
	q := RnlQ
	inv2 := (q + 1) / 2
	eb := HcredEpsBits
	var outs HcredOuts
	for j := 0; j < 3; j++ {
		eJ := make([]int, n)
		for i := 0; i < n; i++ {
			eJ[i] = (a[j][i] + shS[j][i]) * inv2 % q
		}
		ter := make([]int, n)
		for i := 0; i < n; i++ {
			ter[i] = ((b[j][i]-shS[j][i])%q + q) % q
		}
		bit := make([]int, rows*rowBits)
		for i := range bit {
			bit[i] = ((g[j][i]-shB[j][i])%q + q) % q
		}
		del := make([]int, n*eb)
		for i := range del {
			del[i] = ((h[j][i]-shD[j][i])%q + q) % q
		}
		wsh := 0
		for i := 0; i < n; i++ {
			wsh = (wsh + eJ[i]) % q
		}
		S := make([]int, rows)
		Y := make([]int, rows)
		for r := 0; r < rows; r++ {
			acc := 0
			for i := 0; i < n; i++ {
				if H[r].Bit(i) == 1 {
					acc = (acc + eJ[i]) % q
				}
			}
			dec := 0
			for t := 0; t < rowBits; t++ {
				dec = (dec + (1<<t)*shB[j][r*rowBits+t]) % q
			}
			S[r] = ((acc-dec)%q + q) % q
			Y[r] = shB[j][r*rowBits] % q
		}
		msJ := RnlPolyMul(mPoly, shS[j], q, n)
		rnd := make([]int, n)
		for i := 0; i < n; i++ {
			dec := 0
			for t := 0; t < eb; t++ {
				dec = (dec + (1<<t)*shD[j][i*eb+t]) % q
			}
			rnd[i] = ((msJ[i]-dec)%q + q) % q
		}
		outs.Ter[j], outs.Bit[j], outs.Del[j] = ter, bit, del
		outs.Wsh[j], outs.S[j], outs.Y[j], outs.Rnd[j] = wsh, S, Y, rnd
	}
	return outs
}

// hcredCommit binds the statement hash `stmt` into every commitment so that a
// proof replayed against a different statement (nonce, key, or syndrome) fails
// deterministically at the opened-party commitment recomputation — replay
// resistance no longer relies on the (1/3)^R challenge-coincidence chance.
func hcredCommit(j, ri int, stmt, seed []byte, auxS, auxB, auxD, aJ, bJ, gJ, hJ []int,
	outs *HcredOuts) []byte {
	buf := make([]byte, 0, 256)
	buf = append(buf, []byte("HCRED-com")...)
	buf = append(buf, stmt...)
	buf = append(buf, byte(j), byte(ri>>8), byte(ri))
	buf = append(buf, seed...)
	if j == 2 {
		buf = append(buf, hcredSer(auxS)...)
		buf = append(buf, hcredSer(auxB)...)
		buf = append(buf, hcredSer(auxD)...)
	}
	buf = append(buf, hcredSer(aJ)...)
	buf = append(buf, hcredSer(bJ)...)
	buf = append(buf, hcredSer(gJ)...)
	buf = append(buf, hcredSer(hJ)...)
	buf = append(buf, hcredSer(outs.Ter[j])...)
	buf = append(buf, hcredSer(outs.Bit[j])...)
	buf = append(buf, hcredSer(outs.Del[j])...)
	buf = append(buf, hcredSer([]int{outs.Wsh[j]})...)
	buf = append(buf, hcredSer(outs.S[j])...)
	buf = append(buf, hcredSer(outs.Y[j])...)
	buf = append(buf, hcredSer(outs.Rnd[j])...)
	return Hfscx256(buf, nil)
}

// HcredOutputsSer serializes all three parties' cleartext output shares,
// the layout that feeds the Fiat-Shamir hash.  Exported for
// tests/kat/verify_kat_go.go, which compares this port's hcred_prove transcript
// against KAT/operation_replay.json's pinned `outs` field (TODO #307) --
// the same reason QcMdpcPrfDraw is exported (TODO #277): a consumer in
// package main cannot reach an unexported one, and a second
// transcription in the consumer would pin the consumer's opinion of the
// layout rather than the suite's.  Named by the hcred-outputs-ser
// PRIMITIVES row in all four languages.
func HcredOutputsSer(outs *HcredOuts) []byte {
	buf := make([]byte, 0, 1024)
	for j := 0; j < 3; j++ {
		buf = append(buf, hcredSer(outs.Ter[j])...)
		buf = append(buf, hcredSer(outs.Bit[j])...)
		buf = append(buf, hcredSer(outs.Del[j])...)
		buf = append(buf, hcredSer([]int{outs.Wsh[j]})...)
		buf = append(buf, hcredSer(outs.S[j])...)
		buf = append(buf, hcredSer(outs.Y[j])...)
		buf = append(buf, hcredSer(outs.Rnd[j])...)
	}
	return buf
}

func hcredChallenges(stmt, comsSer, outsSer []byte, rounds int) []int {
	seed := Hfscx256(append(append(append([]byte("HCRED-ch"), stmt...),
		comsSer...), outsSer...), nil)
	out := make([]int, 0, rounds)
	for ctr := uint32(0); len(out) < rounds; ctr++ {
		msg := append(append([]byte("HCRED-trit"), seed...),
			byte(ctr>>24), byte(ctr>>16), byte(ctr>>8), byte(ctr))
		blk := Hfscx256(msg, nil)
		for _, b := range blk {
			if b < 252 && len(out) < rounds {
				out = append(out, int(b)%3)
			}
		}
	}
	return out
}

// TODO #261: the KKW preprocessing-model transcript variant is ported
// below as HcredProveKkw/HcredVerifyKkw (search "HCRED-KKW"), alongside
// this ZKBoo-(2,3) path -- both prove the same statement/circuit.  C,
// Java and Python all have it too now -- asymmetry #1 (TODO #261) is
// closed in all four languages.

// HcredProve produces a credential-presentation proof for the compound
// statement (Ring-LWR key C + code syndrome y for the SAME s).
// Production soundness requires rounds ≥ 219.
func HcredProve(sPoly, mPoly, cPoly []int, seedH *BitArray, y *big.Int,
	n, rounds int, msg []byte) (*HcredProof, error) {
	rows, rowBits, _ := HcredParams(n)
	q := RnlQ
	nb, nd := rows*rowBits, n*HcredEpsBits

	H := SternBuildH(seedH)
	W, beta, delta, err := hcredWitness(sPoly, mPoly, cPoly, H, y,
		n, rows, rowBits)
	if err != nil {
		return nil, err
	}
	stmt := hcredStmtHash(mPoly, cPoly, seedH, y, n, msg)

	type exec struct {
		seeds      [3][]byte
		shS, shB   [3][]int
		shD        [3][]int
		a, b, g, h [3][]int
		outs       HcredOuts
	}
	execs := make([]exec, rounds)
	for ri := range execs {
		ex := &execs[ri]
		var tp [3]*hcredTape
		for j := 0; j < 3; j++ {
			sd := make([]byte, 32)
			if _, err := rand.Read(sd); err != nil {
				return nil, err
			}
			ex.seeds[j] = sd
			tp[j] = &hcredTape{seed: sd}
		}
		for j := 0; j < 2; j++ {
			ex.shS[j] = tp[j].draws(n)
			ex.shB[j] = tp[j].draws(nb)
			ex.shD[j] = tp[j].draws(nd)
		}
		ex.shS[2] = make([]int, n)
		for i := 0; i < n; i++ {
			ex.shS[2][i] = ((sPoly[i]-ex.shS[0][i]-ex.shS[1][i])%q + q) % q
		}
		ex.shB[2] = make([]int, nb)
		for i := 0; i < nb; i++ {
			ex.shB[2][i] = ((beta[i]-ex.shB[0][i]-ex.shB[1][i])%q + q) % q
		}
		ex.shD[2] = make([]int, nd)
		for i := 0; i < nd; i++ {
			ex.shD[2][i] = ((delta[i]-ex.shD[0][i]-ex.shD[1][i])%q + q) % q
		}
		var R1, R2, R3, R4 [3][]int
		for j := 0; j < 3; j++ {
			R1[j] = tp[j].draws(n)
			R2[j] = tp[j].draws(n)
			R3[j] = tp[j].draws(nb)
			R4[j] = tp[j].draws(nd)
		}
		for j := 0; j < 3; j++ {
			k := (j + 1) % 3
			ex.a[j] = make([]int, n)
			for i := 0; i < n; i++ {
				ex.a[j][i] = ((ex.shS[j][i]*ex.shS[j][i]+
					ex.shS[k][i]*ex.shS[j][i]+ex.shS[j][i]*ex.shS[k][i]+
					R1[j][i]-R1[k][i])%q + q) % q
			}
		}
		for j := 0; j < 3; j++ {
			k := (j + 1) % 3
			ex.b[j] = make([]int, n)
			for i := 0; i < n; i++ {
				ex.b[j][i] = ((ex.a[j][i]*ex.shS[j][i]+
					ex.a[k][i]*ex.shS[j][i]+ex.a[j][i]*ex.shS[k][i]+
					R2[j][i]-R2[k][i])%q + q) % q
			}
			ex.g[j] = make([]int, nb)
			for i := 0; i < nb; i++ {
				ex.g[j][i] = ((ex.shB[j][i]*ex.shB[j][i]+
					ex.shB[k][i]*ex.shB[j][i]+ex.shB[j][i]*ex.shB[k][i]+
					R3[j][i]-R3[k][i])%q + q) % q
			}
			ex.h[j] = make([]int, nd)
			for i := 0; i < nd; i++ {
				ex.h[j][i] = ((ex.shD[j][i]*ex.shD[j][i]+
					ex.shD[k][i]*ex.shD[j][i]+ex.shD[j][i]*ex.shD[k][i]+
					R4[j][i]-R4[k][i])%q + q) % q
			}
		}
		ex.outs = hcredOutputs(ex.shS, ex.shB, ex.shD, ex.a, ex.b, ex.g,
			ex.h, mPoly, H, n, rows, rowBits)
	}

	var comsSer, outsSer []byte
	coms := make([][3][]byte, rounds)
	for ri := range execs {
		ex := &execs[ri]
		for j := 0; j < 3; j++ {
			coms[ri][j] = hcredCommit(j, ri, stmt, ex.seeds[j],
				ex.shS[2], ex.shB[2], ex.shD[2],
				ex.a[j], ex.b[j], ex.g[j], ex.h[j], &ex.outs)
			comsSer = append(comsSer, coms[ri][j]...)
		}
		outsSer = append(outsSer, HcredOutputsSer(&ex.outs)...)
	}
	chals := hcredChallenges(stmt, comsSer, outsSer, rounds)

	proof := &HcredProof{W: W, Rounds: make([]HcredRound, rounds)}
	for ri := range execs {
		ex := &execs[ri]
		c := chals[ri]
		cp1 := (c + 1) % 3
		rd := &proof.Rounds[ri]
		rd.Coms = coms[ri]
		rd.Outs = ex.outs
		rd.SeedC, rd.SeedC1 = ex.seeds[c], ex.seeds[cp1]
		rd.A1, rd.B1, rd.G1, rd.H1 = ex.a[cp1], ex.b[cp1], ex.g[cp1], ex.h[cp1]
		if c == 2 || cp1 == 2 {
			rd.AuxS, rd.AuxB, rd.AuxD = ex.shS[2], ex.shB[2], ex.shD[2]
		}
	}
	return proof, nil
}

// HcredVerify checks a credential-presentation proof.
func HcredVerify(mPoly, cPoly []int, seedH *BitArray, y *big.Int,
	proof *HcredProof, n, rounds int, msg []byte) bool {
	rows, rowBits, wMax := HcredParams(n)
	q := RnlQ
	inv2 := (q + 1) / 2
	eb := HcredEpsBits
	nb, nd := rows*rowBits, n*eb

	// rounds == 0 satisfies the length check trivially and then skips the
	// per-round loop entirely, returning true for any statement (TODO #275).
	if proof.W < 1 || proof.W > wMax || rounds <= 0 || rounds > ZkpNlMaxRounds ||
		len(proof.Rounds) != rounds {
		return false
	}
	stmt := hcredStmtHash(mPoly, cPoly, seedH, y, n, msg)
	var comsSer, outsSer []byte
	for ri := range proof.Rounds {
		for j := 0; j < 3; j++ {
			comsSer = append(comsSer, proof.Rounds[ri].Coms[j]...)
		}
		outsSer = append(outsSer, HcredOutputsSer(&proof.Rounds[ri].Outs)...)
	}
	H := SternBuildH(seedH)
	lift := RnlLift(cPoly, RnlP, q)
	chals := hcredChallenges(stmt, comsSer, outsSer, rounds)

	for ri := range proof.Rounds {
		rd := &proof.Rounds[ri]
		c := chals[ri]
		cp1 := (c + 1) % 3
		outs := &rd.Outs
		for i := 0; i < n; i++ {
			if (outs.Ter[0][i]+outs.Ter[1][i]+outs.Ter[2][i])%q != 0 {
				return false
			}
		}
		for i := 0; i < nb; i++ {
			if (outs.Bit[0][i]+outs.Bit[1][i]+outs.Bit[2][i])%q != 0 {
				return false
			}
		}
		for i := 0; i < nd; i++ {
			if (outs.Del[0][i]+outs.Del[1][i]+outs.Del[2][i])%q != 0 {
				return false
			}
		}
		if (outs.Wsh[0]+outs.Wsh[1]+outs.Wsh[2])%q != proof.W%q {
			return false
		}
		for r := 0; r < rows; r++ {
			if (outs.S[0][r]+outs.S[1][r]+outs.S[2][r])%q != 0 {
				return false
			}
			if uint((outs.Y[0][r]+outs.Y[1][r]+outs.Y[2][r])%q) != y.Bit(r) {
				return false
			}
		}
		for i := 0; i < n; i++ {
			want := ((lift[i]-HcredEpsOff)%q + q) % q
			if (outs.Rnd[0][i]+outs.Rnd[1][i]+outs.Rnd[2][i])%q != want {
				return false
			}
		}
		// The aux block is there exactly when an opened party is party 2: an
		// unopened one would be a second encoding of the proof (TODO #408).
		needAux := c == 2 || cp1 == 2
		if needAux && (rd.AuxS == nil || rd.AuxB == nil || rd.AuxD == nil) {
			return false
		}
		if !needAux && (rd.AuxS != nil || rd.AuxB != nil || rd.AuxD != nil) {
			return false
		}
		tC := &hcredTape{seed: rd.SeedC}
		tC1 := &hcredTape{seed: rd.SeedC1}
		var shSC, shBC, shDC, shSC1, shBC1, shDC1 []int
		if c != 2 {
			shSC, shBC, shDC = tC.draws(n), tC.draws(nb), tC.draws(nd)
		} else {
			shSC, shBC, shDC = rd.AuxS, rd.AuxB, rd.AuxD
		}
		if cp1 != 2 {
			shSC1, shBC1, shDC1 = tC1.draws(n), tC1.draws(nb), tC1.draws(nd)
		} else {
			shSC1, shBC1, shDC1 = rd.AuxS, rd.AuxB, rd.AuxD
		}
		R1C, R2C := tC.draws(n), tC.draws(n)
		R3C, R4C := tC.draws(nb), tC.draws(nd)
		R1C1, R2C1 := tC1.draws(n), tC1.draws(n)
		R3C1, R4C1 := tC1.draws(nb), tC1.draws(nd)

		aC := make([]int, n)
		for i := 0; i < n; i++ {
			aC[i] = ((shSC[i]*shSC[i]+shSC1[i]*shSC[i]+shSC[i]*shSC1[i]+
				R1C[i]-R1C1[i])%q + q) % q
		}
		bC := make([]int, n)
		for i := 0; i < n; i++ {
			bC[i] = ((aC[i]*shSC[i]+rd.A1[i]*shSC[i]+aC[i]*shSC1[i]+
				R2C[i]-R2C1[i])%q + q) % q
		}
		gC := make([]int, nb)
		for i := 0; i < nb; i++ {
			gC[i] = ((shBC[i]*shBC[i]+shBC1[i]*shBC[i]+shBC[i]*shBC1[i]+
				R3C[i]-R3C1[i])%q + q) % q
		}
		hC := make([]int, nd)
		for i := 0; i < nd; i++ {
			hC[i] = ((shDC[i]*shDC[i]+shDC1[i]*shDC[i]+shDC[i]*shDC1[i]+
				R4C[i]-R4C1[i])%q + q) % q
		}
		var shS3, shB3, shD3, a3, b3, g3, h3 [3][]int
		shS3[c], shS3[cp1] = shSC, shSC1
		shB3[c], shB3[cp1] = shBC, shBC1
		shD3[c], shD3[cp1] = shDC, shDC1
		a3[c], a3[cp1] = aC, rd.A1
		b3[c], b3[cp1] = bC, rd.B1
		g3[c], g3[cp1] = gC, rd.G1
		h3[c], h3[cp1] = hC, rd.H1
		for _, j := range []int{c, cp1} {
			eJ := make([]int, n)
			for i := 0; i < n; i++ {
				eJ[i] = (a3[j][i] + shS3[j][i]) * inv2 % q
			}
			for i := 0; i < n; i++ {
				if ((b3[j][i]-shS3[j][i])%q+q)%q != outs.Ter[j][i] {
					return false
				}
			}
			for i := 0; i < nb; i++ {
				if ((g3[j][i]-shB3[j][i])%q+q)%q != outs.Bit[j][i] {
					return false
				}
			}
			for i := 0; i < nd; i++ {
				if ((h3[j][i]-shD3[j][i])%q+q)%q != outs.Del[j][i] {
					return false
				}
			}
			wsh := 0
			for i := 0; i < n; i++ {
				wsh = (wsh + eJ[i]) % q
			}
			if wsh != outs.Wsh[j] {
				return false
			}
			for r := 0; r < rows; r++ {
				acc := 0
				for i := 0; i < n; i++ {
					if H[r].Bit(i) == 1 {
						acc = (acc + eJ[i]) % q
					}
				}
				dec := 0
				for t := 0; t < rowBits; t++ {
					dec = (dec + (1<<t)*shB3[j][r*rowBits+t]) % q
				}
				if ((acc-dec)%q+q)%q != outs.S[j][r] {
					return false
				}
				if shB3[j][r*rowBits]%q != outs.Y[j][r] {
					return false
				}
			}
			msJ := RnlPolyMul(mPoly, shS3[j], q, n)
			for i := 0; i < n; i++ {
				dec := 0
				for t := 0; t < eb; t++ {
					dec = (dec + (1<<t)*shD3[j][i*eb+t]) % q
				}
				if ((msJ[i]-dec)%q+q)%q != outs.Rnd[j][i] {
					return false
				}
			}
			seedJ := rd.SeedC
			if j == cp1 {
				seedJ = rd.SeedC1
			}
			com := hcredCommit(j, ri, stmt, seedJ, rd.AuxS, rd.AuxB, rd.AuxD,
				a3[j], b3[j], g3[j], h3[j], outs)
			if !bytes.Equal(com, rd.Coms[j]) {
				return false
			}
		}
	}
	return true
}

// ── HCRED-KKW: preprocessing-model MPCitH transcript (TODO #128 Batch 3 /
// ported from Python under TODO #261) ───────────────────────────────────────
//
// Same circuit and statement as HcredProve/HcredVerify, encoded with the
// KKW (Katz-Kolesnikov-Wang 2018) N-party preprocessing paradigm instead of
// ZKBoo-(2,3):
//   * Preprocessing: every wire w carries a mask lambda_w additively shared
//     by N parties; for each mult gate z = x*y the parties also share
//     lambda_x*lambda_y.  All of party i's shares derive from a seed
//     (binary seed tree per emulation) except party N-1's product-share
//     corrections ("aux").
//   * Cut-and-choose: M emulations are committed; a Fiat-Shamir challenge
//     opens M-tau of them completely (root seed only -- the verifier
//     recomputes aux and all commitments), which is what forces aux to be
//     honest.
//   * Online (tau emulations): masked inputs zhat_w = w + lambda_w are
//     published; per mult gate each party broadcasts
//       t_i = -zhat_x*[lambda_y]_i - zhat_y*[lambda_x]_i + [lambda_xy]_i +
//             [lambda_z]_i   (+ zhat_x*zhat_y for party 0),
//     and zhat_z = sum(t_i).  A second challenge hides ONE party per
//     emulation; the proof ships the N-1 other seeds (log2 N tree nodes),
//     the hidden party's broadcasts, and aux when the aux party is opened.
//   * Batched output check: all K output wires are folded into one random
//     linear combination (FS-derived rho in Z_q^K after the broadcasts are
//     bound), so each party broadcasts a single combined mask share u_i --
//     the per-exec escape probability gains only 1/q ~ 2^-16, negligible
//     against the 1/N party-hiding term.
//   * Soundness: a prover cheating in k preprocessing emulations survives
//     with probability C(M-k,M-tau)/C(M,M-tau) * (1/N)^(tau-k); production
//     parameters N=64, M=343, tau=27 give 2^-128 (Picnic2 parameter set).
//     Demo defaults N=4, M=8, tau=4 (illustration only).
//
// Not wired to any CLI in any language -- Python's own KKW path has none
// either, so parity here is this suite-level function pair plus demo
// output, not a new --algo/--transcript flag (SecurityProofs-7.md
// Sec.11.10.8-11.10.10; SECURITY.md's HCRED row).

const (
	HcredKkwDemoN   = 4 // demo parties;      production: 64
	HcredKkwDemoM   = 8 // demo emulations;   production: 343
	HcredKkwDemoTau = 4 // demo online execs; production: 27
)

// kkwGate is one multiplication gate: (xKind,xIdx,yKind,yIdx,zIdx).
// xKind/yKind is 'i' for an input wire ([0,n)=s, [n,n+nb)=beta,
// [n+nb,n+nb+nd)=delta) or 'z' for a Z wire ([0,n)=a, [n,2n)=b,
// [2n,2n+nb)=g, [2n+nb,2n+nb+nd)=h).
type kkwGate struct {
	xKind byte
	xIdx  int
	yKind byte
	yIdx  int
	zIdx  int
}

func hcredKkwGates(n, nb, nd int) []kkwGate {
	gates := make([]kkwGate, 0, 2*n+nb+nd)
	for i := 0; i < n; i++ {
		gates = append(gates, kkwGate{'i', i, 'i', i, i}) // a = s^2
	}
	for i := 0; i < n; i++ {
		gates = append(gates, kkwGate{'z', i, 'i', i, n + i}) // b = a*s
	}
	for i := 0; i < nb; i++ {
		gates = append(gates, kkwGate{'i', n + i, 'i', n + i, 2*n + i}) // g = beta^2
	}
	for i := 0; i < nd; i++ {
		gates = append(gates, kkwGate{'i', n + nb + i, 'i', n + nb + i, 2*n + nb + i}) // h = delta^2
	}
	return gates
}

type kkwNodeKey struct{ L, I int }

// hcredKkwTree expands a binary seed tree; returns (leaves, all nodes).
func hcredKkwTree(root []byte, N int) ([][]byte, map[kkwNodeKey][]byte) {
	levels := bits.Len(uint(N)) - 1
	nodes := map[kkwNodeKey][]byte{{0, 0}: root}
	for l := 0; l < levels; l++ {
		for i := 0; i < (1 << l); i++ {
			par := nodes[kkwNodeKey{l, i}]
			m0 := append(append([]byte{}, []byte("HCRED-tree0")...), par...)
			m1 := append(append([]byte{}, []byte("HCRED-tree1")...), par...)
			nodes[kkwNodeKey{l + 1, 2 * i}] = Hfscx256(m0, nil)
			nodes[kkwNodeKey{l + 1, 2*i + 1}] = Hfscx256(m1, nil)
		}
	}
	leaves := make([][]byte, N)
	for i := 0; i < N; i++ {
		leaves[i] = nodes[kkwNodeKey{levels, i}]
	}
	return leaves, nodes
}

// KkwPathEntry is one sibling-subtree entry in a KKW seed-tree opening.
type KkwPathEntry struct {
	L, I int
	Node []byte
}

// hcredKkwTreeOpen returns the sibling path revealing every leaf except
// `hide` (log2 N nodes).
func hcredKkwTreeOpen(nodes map[kkwNodeKey][]byte, N, hide int) []KkwPathEntry {
	levels := bits.Len(uint(N)) - 1
	out := make([]KkwPathEntry, 0, levels)
	idx := hide
	for l := levels; l >= 1; l-- {
		sib := idx ^ 1
		out = append(out, KkwPathEntry{l, sib, nodes[kkwNodeKey{l, sib}]})
		idx >>= 1
	}
	return out
}

// hcredKkwTreeRecover rebuilds every leaf covered by a sibling path (all
// except the hidden one).
func hcredKkwTreeRecover(path []KkwPathEntry, N int) map[int][]byte {
	levels := bits.Len(uint(N)) - 1
	leaves := map[int][]byte{}
	for _, pe := range path {
		cur := map[int][]byte{pe.I: pe.Node}
		for l := pe.L; l < levels; l++ {
			nxt := map[int][]byte{}
			for ii, nd := range cur {
				m0 := append(append([]byte{}, []byte("HCRED-tree0")...), nd...)
				m1 := append(append([]byte{}, []byte("HCRED-tree1")...), nd...)
				nxt[2*ii] = Hfscx256(m0, nil)
				nxt[2*ii+1] = Hfscx256(m1, nil)
			}
			cur = nxt
		}
		for k, v := range cur {
			leaves[k] = v
		}
	}
	return leaves
}

func kkwLeavesCoverAllExcept(leaves map[int][]byte, N, hide int) bool {
	if len(leaves) != N-1 {
		return false
	}
	for i := 0; i < N; i++ {
		_, ok := leaves[i]
		if i == hide {
			if ok {
				return false
			}
		} else if !ok {
			return false
		}
	}
	return true
}

// hcredKkwParty derives one party's preprocessing shares from its seed.
// Draw order: lambda_in (I), lambda_z (G), lambda_xy (G).
func hcredKkwParty(seed []byte, I, G int) ([]int, []int, []int) {
	tp := &hcredTape{seed: seed}
	return tp.draws(I), tp.draws(G), tp.draws(G)
}

// hcredKkwPre runs one preprocessing emulation from its root seed.
// lamXY[N-1] is already corrected by aux so that sum_i [lambda_xy]_i ==
// lambda_x*lambda_y per gate.
func hcredKkwPre(root []byte, N, I, G int, gates []kkwGate) (
	map[kkwNodeKey][]byte, [][]int, [][]int, [][]int, []int) {
	q := RnlQ
	leaves, nodes := hcredKkwTree(root, N)
	lamIn := make([][]int, N)
	lamZ := make([][]int, N)
	lamXY := make([][]int, N)
	for i := 0; i < N; i++ {
		lamIn[i], lamZ[i], lamXY[i] = hcredKkwParty(leaves[i], I, G)
	}
	tin := make([]int, I)
	for w := 0; w < I; w++ {
		s := 0
		for i := 0; i < N; i++ {
			s += lamIn[i][w]
		}
		tin[w] = ((s % q) + q) % q
	}
	tz := make([]int, G)
	for w := 0; w < G; w++ {
		s := 0
		for i := 0; i < N; i++ {
			s += lamZ[i][w]
		}
		tz[w] = ((s % q) + q) % q
	}
	aux := make([]int, len(gates))
	for gidx, g := range gates {
		var lx, ly int
		if g.xKind == 'i' {
			lx = tin[g.xIdx]
		} else {
			lx = tz[g.xIdx]
		}
		if g.yKind == 'i' {
			ly = tin[g.yIdx]
		} else {
			ly = tz[g.yIdx]
		}
		s := 0
		for i := 0; i < N; i++ {
			s += lamXY[i][gidx]
		}
		cor := (((lx*ly-s)%q)+q)%q
		aux[gidx] = cor
		lamXY[N-1][gidx] = ((lamXY[N-1][gidx]+cor)%q + q) % q
	}
	return nodes, lamIn, lamZ, lamXY, aux
}

// hcredKkwStateCom commits to party j's preprocessing state in emulation e.
func hcredKkwStateCom(e, j int, seed []byte, aux []int) []byte {
	buf := make([]byte, 0, 16+len(seed))
	buf = append(buf, []byte("HCRED-kkwst")...)
	buf = append(buf, byte(e>>8), byte(e))
	buf = append(buf, byte(j))
	buf = append(buf, seed...)
	if aux != nil {
		buf = append(buf, hcredSer(aux)...)
	}
	return Hfscx256(buf, nil)
}

// hcredKkwOutmap applies the (linear) output map of the unified circuit to
// a wire valuation -- used both for masked values zhat and per-party mask
// shares, since the map is linear and so commutes with additive sharing.
func hcredKkwOutmap(vecIn, vecZ, mPoly []int, HRows []*BitArray,
	n, rows, rowBits int) []int {
	q := RnlQ
	inv2 := (q + 1) / 2
	eb := HcredEpsBits
	nb := rows * rowBits
	sArr := vecIn[:n]
	bArr := vecIn[n : n+nb]
	dArr := vecIn[n+nb:]
	aArr := vecZ[:n]
	bZ := vecZ[n : 2*n]
	gArr := vecZ[2*n : 2*n+nb]
	hArr := vecZ[2*n+nb:]

	out := make([]int, 0, n+nb+len(dArr)+1+2*rows+n)
	for i := 0; i < n; i++ {
		out = append(out, (((bZ[i]-sArr[i])%q)+q)%q)
	}
	for i := 0; i < nb; i++ {
		out = append(out, (((gArr[i]-bArr[i])%q)+q)%q)
	}
	for i := range dArr {
		out = append(out, (((hArr[i]-dArr[i])%q)+q)%q)
	}
	wsum := 0
	for i := 0; i < n; i++ {
		wsum += (aArr[i] + sArr[i]) * inv2
	}
	out = append(out, ((wsum%q)+q)%q)
	for r := 0; r < rows; r++ {
		acc := 0
		for i := 0; i < n; i++ {
			if HRows[r].Bit(i) == 1 {
				acc += (aArr[i] + sArr[i]) * inv2
			}
		}
		dec := 0
		for t := 0; t < rowBits; t++ {
			dec += (1 << uint(t)) * bArr[r*rowBits+t]
		}
		out = append(out, (((acc-dec)%q)+q)%q)
	}
	for r := 0; r < rows; r++ {
		out = append(out, ((bArr[r*rowBits]%q)+q)%q)
	}
	sNorm := make([]int, n)
	for i := 0; i < n; i++ {
		sNorm[i] = ((sArr[i] % q) + q) % q
	}
	ms := RnlPolyMul(mPoly, sNorm, q, n)
	for i := 0; i < n; i++ {
		dec := 0
		for t := 0; t < eb; t++ {
			dec += (1 << uint(t)) * dArr[i*eb+t]
		}
		out = append(out, (((ms[i]-dec)%q)+q)%q)
	}
	return out
}

// hcredKkwTargets returns the public output values v_o, in
// hcredKkwOutmap's order.
func hcredKkwTargets(W int, ySynd *big.Int, cPoly []int, n, rows, rowBits int) []int {
	q := RnlQ
	off := HcredEpsOff
	nb := rows * rowBits
	nd := n * HcredEpsBits
	lift := RnlLift(cPoly, RnlP, q)
	v := make([]int, 0, n+nb+nd+1+2*rows+n)
	for i := 0; i < n+nb+nd; i++ {
		v = append(v, 0)
	}
	v = append(v, ((W%q)+q)%q)
	for r := 0; r < rows; r++ {
		v = append(v, 0)
	}
	for r := 0; r < rows; r++ {
		v = append(v, int(ySynd.Bit(r)))
	}
	for i := 0; i < n; i++ {
		v = append(v, (((lift[i]-off)%q)+q)%q)
	}
	return v
}

// hcredKkwFsInts derives `count` FS integers in [0,modulus) via rejection
// sampling from an HFSCX stream.  Uses 1-byte windows for modulus <= 256,
// 2-byte windows above.
func hcredKkwFsInts(tag, material []byte, count, modulus int, distinct bool) []int {
	width := 1
	if modulus > 256 {
		width = 2
	}
	space := 1 << uint(8*width)
	lim := (space / modulus) * modulus
	out := make([]int, 0, count)
	var seen map[int]bool
	if distinct {
		seen = make(map[int]bool, count)
	}
	ctr := uint32(0)
	for len(out) < count {
		msg := make([]byte, 0, 9+len(tag)+len(material)+4)
		msg = append(msg, []byte("HCRED-kkw")...)
		msg = append(msg, tag...)
		msg = append(msg, material...)
		msg = append(msg, byte(ctr>>24), byte(ctr>>16), byte(ctr>>8), byte(ctr))
		blk := Hfscx256(msg, nil)
		ctr++
		for w := 0; w+width <= 32; w += width {
			v := 0
			for b := 0; b < width; b++ {
				v = v<<8 | int(blk[w+b])
			}
			if v < lim && len(out) < count {
				v %= modulus
				if distinct {
					if seen[v] {
						continue
					}
					seen[v] = true
				}
				out = append(out, v)
			}
		}
	}
	return out
}

func intSlicesEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// KkwOnlineProof is the revealed data for one opened (online) emulation.
type KkwOnlineProof struct {
	Path []KkwPathEntry
	ComH []byte
	Pbar int
	Aux  []int // nil iff Pbar == N-1 (aux belongs to N-1's own hidden state then)
	Zin  []int
	T    []int
	U    int
}

// HcredKkwProof is a KKW-encoded credential-presentation proof (TODO #261).
type HcredKkwProof struct {
	W      int
	NPar   int
	M      int
	Tau    int
	Pre    map[int][]byte // e -> root seed, unopened emulations only
	Online map[int]*KkwOnlineProof
}

type kkwPreState struct {
	nodes              map[kkwNodeKey][]byte
	lamIn, lamZ, lamXY [][]int
	aux                []int
	coms               [][]byte
}

type kkwOnlineState struct {
	zin         []int
	tvec        [][]int
	zz          []int
	nodes       map[kkwNodeKey][]byte
	lamIn, lamZ [][]int
	aux         []int
	coms        [][]byte
	us          []int
}

// HcredProveKkw produces a KKW-encoded credential-presentation proof
// (same statement/circuit as HcredProve).  Production soundness needs
// (nPar,m,tau) = (64,343,27) for 2^-128.
func HcredProveKkw(sPoly, mPoly, cPoly []int, seedH *BitArray, y *big.Int,
	n, nPar, m, tau int, msg []byte) (*HcredKkwProof, error) {
	if nPar <= 0 || nPar&(nPar-1) != 0 {
		return nil, fmt.Errorf("HcredProveKkw: N_par must be a power of two")
	}
	rows, rowBits, _ := HcredParams(n)
	q := RnlQ
	nb := rows * rowBits
	nd := n * HcredEpsBits
	I := n + nb + nd
	G := 2*n + nb + nd
	gates := hcredKkwGates(n, nb, nd)

	H := SternBuildH(seedH)
	W, beta, delta, err := hcredWitness(sPoly, mPoly, cPoly, H, y, n, rows, rowBits)
	if err != nil {
		return nil, err
	}
	wIn := make([]int, 0, I)
	for _, x := range sPoly {
		wIn = append(wIn, ((x%q)+q)%q)
	}
	wIn = append(wIn, beta...)
	wIn = append(wIn, delta...)
	stmt := hcredStmtHash(mPoly, cPoly, seedH, y, n, msg)

	// Preprocessing: M emulations, commit.
	roots := make([][]byte, m)
	pre := make([]kkwPreState, m)
	hEs := make([][]byte, m)
	lvl := bits.Len(uint(nPar)) - 1
	for e := 0; e < m; e++ {
		root := make([]byte, 32)
		if _, err := rand.Read(root); err != nil {
			return nil, err
		}
		nodes, lamIn, lamZ, lamXY, aux := hcredKkwPre(root, nPar, I, G, gates)
		coms := make([][]byte, nPar)
		for j := 0; j < nPar; j++ {
			var a []int
			if j == nPar-1 {
				a = aux
			}
			coms[j] = hcredKkwStateCom(e, j, nodes[kkwNodeKey{lvl, j}], a)
		}
		buf := append([]byte("HCRED-kkwem"), byte(e>>8), byte(e))
		for _, c := range coms {
			buf = append(buf, c...)
		}
		hEs[e] = Hfscx256(buf, nil)
		roots[e] = root
		pre[e] = kkwPreState{nodes, lamIn, lamZ, lamXY, aux, coms}
	}
	preBuf := append([]byte("HCRED-kkwpre"), stmt...)
	for _, h := range hEs {
		preBuf = append(preBuf, h...)
	}
	hPre := Hfscx256(preBuf, nil)

	// Challenge 1: cut-and-choose subset.
	subset := hcredKkwFsInts([]byte("c1"), hPre, tau, m, true)
	sort.Ints(subset)

	// Online phase for the tau selected emulations.
	online := map[int]*kkwOnlineState{}
	for _, e := range subset {
		ps := pre[e]
		tin := make([]int, I)
		for w := 0; w < I; w++ {
			s := 0
			for i := 0; i < nPar; i++ {
				s += ps.lamIn[i][w]
			}
			tin[w] = ((s % q) + q) % q
		}
		zin := make([]int, I)
		for w := 0; w < I; w++ {
			zin[w] = ((wIn[w]+tin[w])%q + q) % q
		}
		tvec := make([][]int, nPar)
		for j := range tvec {
			tvec[j] = make([]int, len(gates))
		}
		zz := make([]int, G)
		for gidx, g := range gates {
			var zx, zy int
			if g.xKind == 'i' {
				zx = zin[g.xIdx]
			} else {
				zx = zz[g.xIdx]
			}
			if g.yKind == 'i' {
				zy = zin[g.yIdx]
			} else {
				zy = zz[g.yIdx]
			}
			acc := 0
			for j := 0; j < nPar; j++ {
				var lx, ly int
				if g.xKind == 'i' {
					lx = ps.lamIn[j][g.xIdx]
				} else {
					lx = ps.lamZ[j][g.xIdx]
				}
				if g.yKind == 'i' {
					ly = ps.lamIn[j][g.yIdx]
				} else {
					ly = ps.lamZ[j][g.yIdx]
				}
				t := -zx*ly - zy*lx + ps.lamXY[j][gidx] + ps.lamZ[j][g.zIdx]
				if j == 0 {
					t += zx * zy
				}
				t = ((t % q) + q) % q
				tvec[j][gidx] = t
				acc += t
			}
			zz[g.zIdx] = ((acc % q) + q) % q
		}
		online[e] = &kkwOnlineState{zin: zin, tvec: tvec, zz: zz, nodes: ps.nodes,
			lamIn: ps.lamIn, lamZ: ps.lamZ, aux: ps.aux, coms: ps.coms}
	}

	// Batched output check.
	var mskParts []byte
	for _, e := range subset {
		mskParts = append(mskParts, hcredSer(online[e].zin)...)
		for j := 0; j < nPar; j++ {
			mskParts = append(mskParts, hcredSer(online[e].tvec[j])...)
		}
	}
	hMsk := Hfscx256(append([]byte("HCRED-kkwmsk"), mskParts...), nil)
	K := I + 1 + 2*rows + n
	rhoSeed := Hfscx256(append(append(append([]byte("HCRED-kkwrho"), stmt...), hPre...), hMsk...), nil)
	rho := (&hcredTape{seed: rhoSeed}).draws(K)
	var comOns []byte
	for _, e := range subset {
		od := online[e]
		us := make([]int, nPar)
		for j := 0; j < nPar; j++ {
			lo := hcredKkwOutmap(od.lamIn[j], od.lamZ[j], mPoly, H, n, rows, rowBits)
			s := 0
			for k := 0; k < K; k++ {
				s += rho[k] * lo[k]
			}
			us[j] = ((s % q) + q) % q
		}
		od.us = us
		for j := 0; j < nPar; j++ {
			buf := append([]byte("HCRED-kkwon"), byte(e>>8), byte(e), byte(j))
			buf = append(buf, hcredSer(od.tvec[j])...)
			buf = append(buf, hcredSer([]int{us[j]})...)
			comOns = append(comOns, Hfscx256(buf, nil)...)
		}
	}
	hOn := Hfscx256(append([]byte("HCRED-kkwhon"), comOns...), nil)

	// Challenge 2: hidden party per online emulation.
	c2mat := append(append(append([]byte{}, hPre...), hMsk...), hOn...)
	pbars := hcredKkwFsInts([]byte("c2"), c2mat, tau, nPar, false)

	// Assemble proof.
	subsetSet := make(map[int]bool, len(subset))
	for _, e := range subset {
		subsetSet[e] = true
	}
	proofPre := map[int][]byte{}
	for e := 0; e < m; e++ {
		if !subsetSet[e] {
			proofPre[e] = roots[e]
		}
	}
	proofOn := map[int]*KkwOnlineProof{}
	for k, e := range subset {
		pb := pbars[k]
		od := online[e]
		path := hcredKkwTreeOpen(od.nodes, nPar, pb)
		var aux []int
		if pb != nPar-1 {
			aux = od.aux
		}
		proofOn[e] = &KkwOnlineProof{
			Path: path,
			ComH: od.coms[pb],
			Pbar: pb,
			Aux:  aux,
			Zin:  od.zin,
			T:    od.tvec[pb],
			U:    od.us[pb],
		}
	}
	return &HcredKkwProof{W: W, NPar: nPar, M: m, Tau: tau, Pre: proofPre, Online: proofOn}, nil
}

// HcredVerifyKkw verifies a KKW-encoded credential-presentation proof.
func HcredVerifyKkw(mPoly, cPoly []int, seedH *BitArray, y *big.Int,
	proof *HcredKkwProof, n int, msg []byte) bool {
	rows, rowBits, wMax := HcredParams(n)
	q := RnlQ
	nb := rows * rowBits
	nd := n * HcredEpsBits
	I := n + nb + nd
	G := 2*n + nb + nd
	nPar, m, tau := proof.NPar, proof.M, proof.Tau
	if nPar <= 0 || nPar&(nPar-1) != 0 || tau < 1 || tau > m {
		return false
	}
	W := proof.W
	if W < 1 || W > wMax {
		return false
	}
	if len(proof.Pre) != m-tau || len(proof.Online) != tau {
		return false
	}
	gates := hcredKkwGates(n, nb, nd)
	H := SternBuildH(seedH)
	stmt := hcredStmtHash(mPoly, cPoly, seedH, y, n, msg)
	lvl := bits.Len(uint(nPar)) - 1

	hEs := make([][]byte, m)
	onLeaves := map[int]map[int][]byte{}
	for e, root := range proof.Pre {
		if e < 0 || e >= m {
			return false
		}
		nodes, _, _, _, aux := hcredKkwPre(root, nPar, I, G, gates)
		coms := make([][]byte, nPar)
		for j := 0; j < nPar; j++ {
			var a []int
			if j == nPar-1 {
				a = aux
			}
			coms[j] = hcredKkwStateCom(e, j, nodes[kkwNodeKey{lvl, j}], a)
		}
		buf := append([]byte("HCRED-kkwem"), byte(e>>8), byte(e))
		for _, c := range coms {
			buf = append(buf, c...)
		}
		hEs[e] = Hfscx256(buf, nil)
	}
	for e, od := range proof.Online {
		if e < 0 || e >= m {
			return false
		}
		pb := od.Pbar
		if pb < 0 || pb >= nPar {
			return false
		}
		if pb != nPar-1 && od.Aux == nil {
			return false
		}
		leaves := hcredKkwTreeRecover(od.Path, nPar)
		if !kkwLeavesCoverAllExcept(leaves, nPar, pb) {
			return false
		}
		onLeaves[e] = leaves
		coms := make([][]byte, nPar)
		for j := 0; j < nPar; j++ {
			if j == pb {
				coms[j] = od.ComH
			} else {
				var a []int
				if j == nPar-1 {
					a = od.Aux
				}
				coms[j] = hcredKkwStateCom(e, j, leaves[j], a)
			}
		}
		buf := append([]byte("HCRED-kkwem"), byte(e>>8), byte(e))
		for _, c := range coms {
			buf = append(buf, c...)
		}
		hEs[e] = Hfscx256(buf, nil)
	}
	for _, h := range hEs {
		if h == nil {
			return false
		}
	}
	preBuf := append([]byte("HCRED-kkwpre"), stmt...)
	for _, h := range hEs {
		preBuf = append(preBuf, h...)
	}
	hPre := Hfscx256(preBuf, nil)

	// Challenge-1 consistency.
	subset := hcredKkwFsInts([]byte("c1"), hPre, tau, m, true)
	sort.Ints(subset)
	onlineKeys := make([]int, 0, len(proof.Online))
	for e := range proof.Online {
		onlineKeys = append(onlineKeys, e)
	}
	sort.Ints(onlineKeys)
	if !intSlicesEqual(subset, onlineKeys) {
		return false
	}

	// Re-emulate opened parties online.
	emu := map[int]*kkwEmu{}
	for _, e := range subset {
		od := proof.Online[e]
		zin := od.Zin
		if len(zin) != I || len(od.T) != len(gates) {
			return false
		}
		shares := map[int]kkwShare{}
		for j, seed := range onLeaves[e] {
			li, lz, lxy := hcredKkwParty(seed, I, G)
			if j == nPar-1 {
				if len(od.Aux) != G {
					return false
				}
				for g := 0; g < G; g++ {
					lxy[g] = ((lxy[g]+od.Aux[g])%q + q) % q
				}
			}
			shares[j] = kkwShare{li, lz, lxy}
		}
		tvec := map[int][]int{}
		for j := range shares {
			tvec[j] = make([]int, len(gates))
		}
		zz := make([]int, G)
		for gidx, g := range gates {
			var zx, zy int
			if g.xKind == 'i' {
				zx = zin[g.xIdx]
			} else {
				zx = zz[g.xIdx]
			}
			if g.yKind == 'i' {
				zy = zin[g.yIdx]
			} else {
				zy = zz[g.yIdx]
			}
			acc := od.T[gidx]
			for j, sh := range shares {
				var lx, ly int
				if g.xKind == 'i' {
					lx = sh.li[g.xIdx]
				} else {
					lx = sh.lz[g.xIdx]
				}
				if g.yKind == 'i' {
					ly = sh.li[g.yIdx]
				} else {
					ly = sh.lz[g.yIdx]
				}
				t := -zx*ly - zy*lx + sh.lxy[gidx] + sh.lz[g.zIdx]
				if j == 0 {
					t += zx * zy
				}
				t = ((t % q) + q) % q
				tvec[j][gidx] = t
				acc += t
			}
			zz[g.zIdx] = ((acc % q) + q) % q
		}
		emu[e] = &kkwEmu{shares: shares, tvec: tvec, zz: zz}
	}

	// Batched output check + challenge-2 consistency.
	var mskParts []byte
	for _, e := range subset {
		od := proof.Online[e]
		mskParts = append(mskParts, hcredSer(od.Zin)...)
		for j := 0; j < nPar; j++ {
			var tv []int
			if j == od.Pbar {
				tv = od.T
			} else {
				tv = emu[e].tvec[j]
			}
			mskParts = append(mskParts, hcredSer(tv)...)
		}
	}
	hMsk := Hfscx256(append([]byte("HCRED-kkwmsk"), mskParts...), nil)
	K := I + 1 + 2*rows + n
	rhoSeed := Hfscx256(append(append(append([]byte("HCRED-kkwrho"), stmt...), hPre...), hMsk...), nil)
	rho := (&hcredTape{seed: rhoSeed}).draws(K)
	targets := hcredKkwTargets(W, y, cPoly, n, rows, rowBits)

	var comOns []byte
	for _, e := range subset {
		od := proof.Online[e]
		pb := od.Pbar
		usum := ((od.U % q) + q) % q
		js := make([]int, 0, len(emu[e].shares))
		for j := range emu[e].shares {
			js = append(js, j)
		}
		sort.Ints(js)
		for _, j := range js {
			sh := emu[e].shares[j]
			lo := hcredKkwOutmap(sh.li, sh.lz, mPoly, H, n, rows, rowBits)
			s := 0
			for k := 0; k < K; k++ {
				s += rho[k] * lo[k]
			}
			usum = ((usum+s)%q + q) % q
		}
		zo := hcredKkwOutmap(od.Zin, emu[e].zz, mPoly, H, n, rows, rowBits)
		lhs := 0
		for k := 0; k < K; k++ {
			diff := (((zo[k]-targets[k])%q)+q)%q
			lhs += rho[k] * diff
		}
		lhs = ((lhs % q) + q) % q
		if lhs != usum {
			return false
		}
		for j := 0; j < nPar; j++ {
			var tv []int
			var uj int
			if j == pb {
				tv = od.T
				uj = od.U
			} else {
				tv = emu[e].tvec[j]
				sh := emu[e].shares[j]
				lo := hcredKkwOutmap(sh.li, sh.lz, mPoly, H, n, rows, rowBits)
				s := 0
				for k := 0; k < K; k++ {
					s += rho[k] * lo[k]
				}
				uj = ((s % q) + q) % q
			}
			buf := append([]byte("HCRED-kkwon"), byte(e>>8), byte(e), byte(j))
			buf = append(buf, hcredSer(tv)...)
			buf = append(buf, hcredSer([]int{uj})...)
			comOns = append(comOns, Hfscx256(buf, nil)...)
		}
	}
	hOn := Hfscx256(append([]byte("HCRED-kkwhon"), comOns...), nil)
	c2mat := append(append(append([]byte{}, hPre...), hMsk...), hOn...)
	pbars := hcredKkwFsInts([]byte("c2"), c2mat, tau, nPar, false)
	for k, e := range subset {
		if proof.Online[e].Pbar != pbars[k] {
			return false
		}
	}
	return true
}

type kkwShare struct {
	li, lz, lxy []int
}

type kkwEmu struct {
	shares map[int]kkwShare
	tvec   map[int][]int
	zz     []int
}

// HcredBindMsg derives the issuer-signature message binding (m, C, seed_H, y).
func HcredBindMsg(mPoly, cPoly []int, seedH *BitArray, y *big.Int,
	n, issuerN int) *BitArray {
	digest := hcredStmtHash(mPoly, cPoly, seedH, y, n, []byte("HCRED-issue"))
	v := new(big.Int).SetBytes(digest)
	v.Rsh(v, uint(256-issuerN))
	return NewBitArray(issuerN, v)
}

// HcredIssue signs the credential pair (m, C, seed_H, y) with HPKS-Stern-F.
func HcredIssue(mPoly, cPoly []int, seedH *BitArray, y *big.Int, n int,
	issuerE, issuerSeed *BitArray, rounds int) *SternSig {
	msg := HcredBindMsg(mPoly, cPoly, seedH, y, n, issuerSeed.Size())
	return HpksSternFSign(msg, issuerE, issuerSeed, rounds)
}

// HcredIssueL is HcredIssue for a long-form issuer key (TODO #382): the
// issuer signs the whole 256-bit statement digest.
func HcredIssueL(mPoly, cPoly []int, seedH *BitArray, y *big.Int, n int,
	issuerE, issuerSeed []byte, rounds int) *SternLSig {
	return HpksSternLSign(HcredBindMsg(mPoly, cPoly, seedH, y, n, 256), issuerE, issuerSeed, rounds)
}

// HcredCredVerifyL is HcredCredVerify for a long-form issuer key.
func HcredCredVerifyL(mPoly, cPoly []int, seedH *BitArray, y *big.Int, n int,
	credSig *SternLSig, issuerSeed, issuerSyn []byte) bool {
	return HpksSternLVerify(HcredBindMsg(mPoly, cPoly, seedH, y, n, 256), credSig, issuerSeed, issuerSyn)
}

// HcredCredVerify checks the issuer's signature over (m, C, seed_H, y).
func HcredCredVerify(mPoly, cPoly []int, seedH *BitArray, y *big.Int, n int,
	credSig *SternSig, issuerSeed *BitArray, issuerSyn *big.Int) bool {
	msg := HcredBindMsg(mPoly, cPoly, seedH, y, n, issuerSeed.Size())
	return HpksSternFVerify(msg, credSig, issuerSeed, issuerSyn)
}

// ---------------------------------------------------------------------------
// QC-MDPC Niederreiter KEM (HPKE-Stern-KEM) — BGF decoder
// Parameters r=12323, d=71, t=134 — BIKE-128, adopted verbatim (TODO #276).
// Polynomials are big.Int coefficient vectors in GF(2)[x]/(x^r - 1); supports
// are ascending index slices in [0, r).
//
// These replace the toy set r=523, d=15, t=18 that shipped through v6.7.3 and
// was worth ~2^21 classical operations.  Adopting the parameters means adopting
// the DECODER: BIKE's threshold rule is affine in the SYNDROME WEIGHT where the
// old one was affine in d, and each fails outright at the other's d.  See
// SecurityProofs-5.md §11.8.9 and herradura.h's own note.
// ---------------------------------------------------------------------------

const (
	QcMdpcR      = 12323
	QcMdpcD      = 71
	QcMdpcT      = 134
	QcMdpcNbIter = 5
	QcMdpcRBytes = (QcMdpcR + 7) / 8 // 1541

	// BIKE Level 1's threshold rule (BIKE spec §2.4.2), affine in the weight
	// of the private syndrome with a floor.  The TRUNCATION is part of the
	// rule: int() here, (int) in C and Java, int() in Python all truncate
	// toward zero on a positive operand, so all four floor it identically.
	QcMdpcThSlope  = 0.0069722
	QcMdpcThOffset = 13.530
	QcMdpcThMin    = 36

	// Gray band width.  BIKE's is 3; the toy set's decoder used 2.
	QcMdpcTau = 3
)

// qcMdpcPrf is an NL-FSCX-based deterministic bit generator.
type qcMdpcPrf struct {
	seed *big.Int // 256-bit
	ctr  uint64
	buf  []byte
	pos  int
	// hm is H's input (TODO #447): when non-nil, block_i =
	// HFSCX-256-DS(0x13, hm || i_be32) instead of the NL-FSCX block, and the
	// word, uniformIdx and sparseSupport draws above the refill are unchanged.
	hm []byte
}

// qcprfMaxIdxBytes is the widest uniform draw the sampler serves.  Raising it
// needs the index types of every consumer widened with it.
const qcprfMaxIdxBytes = 4

func newQcMdpcPrf(seed *big.Int) *qcMdpcPrf {
	m := bitArrayMask(256)
	return &qcMdpcPrf{seed: new(big.Int).And(seed, m)}
}

// word returns the next nbytes of keystream, big-endian.  A block that cannot
// serve a whole word is discarded rather than straddled, so a draw never
// depends on two blocks.  At the two-byte width every block divides evenly and
// nothing is discarded at all.
func (p *qcMdpcPrf) word(nbytes int) uint64 {
	if p.pos+nbytes > len(p.buf) {
		if p.hm != nil {
			in := make([]byte, len(p.hm)+4)
			copy(in, p.hm)
			binary.BigEndian.PutUint32(in[len(p.hm):], uint32(p.ctr))
			p.buf = Hfscx256DS(qcMdpcDsH, in, nil)
		} else {
			x := NewBitArray(256, new(big.Int).Xor(p.seed, new(big.Int).SetUint64(p.ctr)))
			rolx := x.RotateLeft(256 / 8)            // 32
			block := NlFscxRevolveV1(rolx, x, 256/4) // 64
			p.buf = block.Bytes()
		}
		p.pos = 0
		p.ctr++
	}
	var w uint64
	for k := 0; k < nbytes; k++ {
		w = w<<8 | uint64(p.buf[p.pos])
		p.pos++
	}
	return w
}

// qcprfIdxBytes is the number of bytes one uniform draw below m needs: the
// smallest w with 256^w >= m.  Sizing the draw from the modulus rather than
// fixing it at two bytes is what lifts the sampler's ceiling (TODO #277).  It
// costs nothing where it matters: w is 2 for every modulus below 65537, so the
// old r = 523 / 2r = 1046, the deployed r = 12323 / 2r = 24646 and BIKE-192's
// moduli all consume the keystream exactly as the 16-bit-only sampler did, and
// every pinned QC-MDPC artifact still holds.
func qcprfIdxBytes(m int) int {
	w := 1
	for w < qcprfMaxIdxBytes && uint64(m-1)>>(8*w) != 0 {
		w++
	}
	return w
}

// uniformIdx returns a uniform index in [0, m) by rejection sampling.  It
// panics on a modulus it cannot serve instead of looping: above the draw width
// the acceptance limit is zero and every draw is rejected, so the unguarded
// form is an infinite loop with no diagnostic rather than an error (TODO #277).
func (p *qcMdpcPrf) uniformIdx(m int) int {
	if m < 1 {
		panic(fmt.Sprintf("qcprf uniformIdx: modulus must be >= 1, got %d", m))
	}
	nb := qcprfIdxBytes(m)
	span := uint64(1) << (8 * nb)
	if uint64(m) > span {
		panic(fmt.Sprintf("qcprf uniformIdx: modulus %d exceeds the sampler's "+
			"%d-bit draw width", m, 8*qcprfMaxIdxBytes))
	}
	lim := (span / uint64(m)) * uint64(m)
	for {
		w := p.word(nb)
		if w < lim {
			return int(w % uint64(m))
		}
	}
}

func (p *qcMdpcPrf) sparseSupport(r, d int, exclude map[int]bool) []int {
	seen := make(map[int]bool)
	sup := make([]int, 0, d)
	for len(sup) < d {
		i := p.uniformIdx(r)
		if seen[i] || (exclude != nil && exclude[i]) {
			continue
		}
		seen[i] = true
		sup = append(sup, i)
	}
	return sup
}

// QcMdpcPrfDraw draws n distinct indices below m from the QC-MDPC seed
// expansion of seed, and reports the byte width the draw used.
//
// Exported only so the security-test harness can reach the PRF: it is a
// separate module, while C's static header, Python's module and Java's
// package-private nested class are all readable in place by their own
// harnesses.  Security test [52]'s vector is the reason it exists (TODO #277).
func QcMdpcPrfDraw(seed *big.Int, m, n int) ([]int, int) {
	p := newQcMdpcPrf(seed)
	return p.sparseSupport(m, n, nil), qcprfIdxBytes(m)
}

// qcpRotate returns dense * x^j mod (x^r - 1).
func qcpRotate(dense *big.Int, j, r int) *big.Int {
	mask := bitArrayMask(r)
	left := new(big.Int).Lsh(dense, uint(j))
	res := new(big.Int).And(left, mask)
	if j > 0 {
		right := new(big.Int).Rsh(dense, uint(r-j))
		res.Xor(res, new(big.Int).And(right, mask))
	}
	return res
}

// qcpMulSparse returns dense * (sum_{j in sup} x^j) mod (x^r - 1).
func qcpMulSparse(dense *big.Int, sup []int, r int) *big.Int {
	acc := new(big.Int)
	for _, j := range sup {
		acc.Xor(acc, qcpRotate(dense, j, r))
	}
	return acc
}

// qcpWeight returns the Hamming weight of x.  big.Int has no popcount, and
// Bits() is the limb slice, so this is one pass over ceil(r/word) limbs.
func qcpWeight(x *big.Int) int {
	n := 0
	for _, w := range x.Bits() {
		n += bits.OnesCount(uint(w))
	}
	return n
}

// QcMdpcMul returns a * b mod (x^r - 1).
//
// THE LOOP IS OVER THE LIGHTER OPERAND, AND SINCE TODO #334 THIS FUNCTION
// CHOOSES RATHER THAN THE CALL SITE.  Cyclic convolution over GF(2) commutes,
// so both orders give the same bits and cost one qcpRotate per set bit of
// whichever one is walked.  TODO #332 found QcMdpcEncap calling it as
// QcMdpcMul(e1, hPub) -- the SPARSE operand in the a slot -- paying 230.9 ms
// per encapsulation walking hPub's ~6162 set bits against 3.752 ms for this
// same function with its arguments swapped, in all four ports.
//
// IT FIXED THE CALL SITE AND LEFT THE TRAP, and wrote a false reason past it:
// this comment said the remaining callers compute h1 * h0^-1 with "both
// operands dense, nothing to choose".  h1 IS THE PRIVATE KEY HALF, of weight
// exactly QcMdpcD = 71, so keygen, pkey --pubout and kex --our-kem were all
// transposed too, by a further ~87x.  Asking the caller is what has now been
// got wrong twice; one weight of each operand is a limb pass against the work
// it saves.  It is also the better leak: the iteration count becomes
// min(wt(a), wt(b)), which at every call site here is the PUBLIC constant
// QcMdpcD and not the ~r/2 weight of a secret-derived inverse.
func QcMdpcMul(a, b *big.Int) *big.Int {
	r := QcMdpcR
	walk, shift := b, a
	if qcpWeight(a) < qcpWeight(b) {
		walk, shift = a, b
	}
	acc := new(big.Int)
	bb := new(big.Int).Set(walk)
	for bb.Sign() != 0 {
		j := lowestSetBit(bb)
		bb.SetBit(bb, j, 0)
		acc.Xor(acc, qcpRotate(shift, j, r))
	}
	return acc
}

func lowestSetBit(x *big.Int) int {
	for i := 0; ; i++ {
		if x.Bit(i) == 1 {
			return i
		}
	}
}

// QcMdpcInv returns h^{-1} mod (x^r - 1) via extended Euclid in GF(2)[x].
func QcMdpcInv(h *big.Int) (*big.Int, bool) {
	r := QcMdpcR
	mod := new(big.Int).SetBit(big.NewInt(1), r, 1) // x^r + 1
	a := new(big.Int).Set(mod)
	b := new(big.Int).Set(h)
	u0 := big.NewInt(0)
	u1 := big.NewInt(1)
	for b.Sign() != 0 {
		da := a.BitLen() - 1
		db := b.BitLen() - 1
		if da < db {
			a, b = b, a
			u0, u1 = u1, u0
			da, db = db, da
		}
		sh := da - db
		a.Xor(a, new(big.Int).Lsh(b, uint(sh)))
		u0.Xor(u0, new(big.Int).Lsh(u1, uint(sh)))
	}
	if a.Cmp(big.NewInt(1)) != 0 {
		return nil, false
	}
	// reduce u0 mod (x^r - 1)
	for i := u0.BitLen() - 1; i >= r; i-- {
		if u0.Bit(i) == 1 {
			u0.SetBit(u0, i, 0)
			u0.SetBit(u0, i-r, u0.Bit(i-r)^1)
		}
	}
	return u0, true
}

// FO transform with implicit rejection + weak-key screen (TODO #235).
// Domain-separation tags in Hfscx256DS's namespace (0x01/0x02/0x03 taken).
const (
	qcMdpcDsZSeed = 0x12 // z, derived from the private polynomials
	// BIKE's FO transform (TODO #447), with the hashes TODO #450 fixed
	// (SecurityProofs-5.md §11.8.12).  0x10 and 0x11, the pre-#447
	// session-key tags, are retired; qcmdpc_fo_hash.py fails any other use
	// of 0x13-0x15.
	qcMdpcDsH = 0x13 // H: m -> e, the sampler's keystream
	qcMdpcDsL = 0x14 // L: e -> the 32-byte mask on m
	qcMdpcDsK = 0x15 // K: (m or z, c0, c1) -> session key
	// QcMdpcMBytes is the width of m, c1 and z.
	QcMdpcMBytes = 32

	// Weak-key screen bound.  5 was read off a MEASURED DFR cliff at the old
	// r=523, d=15 (TODO #218 §4).  TODO #276 believed that measurement could
	// not be repeated at these parameters — locating a cliff needs a
	// measurable DFR and removing one is what the parameter change is for —
	// and stated a surrogate in advance instead: keep the screen a tail cut
	// costing under one keygen retry in 200, which gives 6 at d=71.  A
	// retry-budget choice, not a cliff.
	//
	// TODO #285 measured the cliff anyway and the bound holds with room to
	// spare.  What is unmeasurable here is a DFR DIFFERENCE among ORDINARY
	// keys; a weak key fails near 100% of the time, so no such resolution is
	// needed.  The cliff has moved from 6->7 to 31->32, leaving this
	// bound conservative by about 5x, and the tail it cuts decodes
	// indistinguishably from an accepted key at this width
	// (SecurityProofs-5.md §11.8.7, "Re-pointed at the deployed parameters").
	qcMdpcMaxMult = 6
)

// qcMdpcMaxMultiplicity is the largest multiplicity in the multiset of cyclic
// distances within sup.
func qcMdpcMaxMultiplicity(sup []int, r int) int {
	cnt := make([]int, r/2+1)
	best := 0
	for i := 0; i < len(sup); i++ {
		for j := i + 1; j < len(sup); j++ {
			dd := sup[j] - sup[i]
			if dd < 0 {
				dd = -dd
			}
			if dd > r-dd {
				dd = r - dd
			}
			cnt[dd]++
			if cnt[dd] > best {
				best = cnt[dd]
			}
		}
	}
	return best
}

// QcMdpcKeyIsStrong applies the weak-key screen (TODO #235 Part 1).  Exported
// so an imported key can be screened too — QcMdpcKeygen is not the only way a
// private key arrives.
func QcMdpcKeyIsStrong(sup0, sup1 []int) bool {
	return qcMdpcMaxMultiplicity(sup0, QcMdpcR) <= qcMdpcMaxMult &&
		qcMdpcMaxMultiplicity(sup1, QcMdpcR) <= qcMdpcMaxMult
}

// qcMdpcFoH is (e0, e1, e1's support) = H(m) (TODO #447): the shipped
// weight-t sampler over 2r positions, fed by HFSCX-256-DS(0x13, m || i_be32).
func qcMdpcFoH(m []byte) (e0, e1 *big.Int, supE1 []int) {
	r := QcMdpcR
	hp := &qcMdpcPrf{seed: new(big.Int), hm: append([]byte(nil), m...)}
	supE := hp.sparseSupport(2*r, QcMdpcT, nil)
	e0, e1 = new(big.Int), new(big.Int)
	supE1 = make([]int, 0, QcMdpcT)
	for _, j := range supE {
		if j < r {
			e0.SetBit(e0, j, 1)
		} else {
			e1.SetBit(e1, j-r, 1)
			supE1 = append(supE1, j-r)
		}
	}
	return e0, e1, supE1
}

// QcMdpcFoL is L(e0, e1) = HFSCX-256-DS(0x14, e0 || e1), r-bit little-endian each.
// Exported, with QcMdpcFoK, so a test can build a sender-chosen-error
// ciphertext and assert that decapsulation rejects it (TODO #447).
func QcMdpcFoL(e0, e1 *big.Int) []byte {
	rb := QcMdpcRBytes
	buf := make([]byte, 2*rb)
	putLE(buf[:rb], e0)
	putLE(buf[rb:], e1)
	return Hfscx256DS(qcMdpcDsL, buf, nil)
}

// QcMdpcFoK is K(x, c0, c1) = HFSCX-256-DS(0x15, x || c0 || c1), x = m or z.
// Domain-separated because HFSCX-256 is Merkle-Damgard and FO re-encryption
// hashes attacker-influenced data; the whole ciphertext is bound in so a key is
// only ever valid for the ciphertext it came from.
func QcMdpcFoK(x []byte, c0 *big.Int, c1 []byte) []byte {
	rb := QcMdpcRBytes
	buf := make([]byte, QcMdpcMBytes+rb+QcMdpcMBytes)
	copy(buf, x)
	putLE(buf[QcMdpcMBytes:QcMdpcMBytes+rb], c0)
	copy(buf[QcMdpcMBytes+rb:], c1)
	return Hfscx256DS(qcMdpcDsK, buf, nil)
}

func xorBytes32(a, b []byte) []byte {
	out := make([]byte, QcMdpcMBytes)
	for i := range out {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// qcMdpcZSeed is z = HFSCX-256-DS(0x12, h0 || h1), the implicit-rejection
// secret.  Derived rather than stored, so the private-key PEM is unchanged and
// an imported key gets the same z as the key that generated it.  Taken from the
// polynomials, which are canonical — support order is a sampling artefact and
// does not survive a PEM round-trip.
func qcMdpcZSeed(sup0, sup1 []int) []byte {
	rb := QcMdpcRBytes
	buf := make([]byte, 2*rb)
	putLE(buf[:rb], supportToPoly(sup0))
	putLE(buf[rb:], supportToPoly(sup1))
	return Hfscx256DS(qcMdpcDsZSeed, buf, nil)
}

// QcMdpcKeygen generates a QC-MDPC key pair.  seed==nil uses OS randomness.
// Keys failing the weak-key screen are rejected and redrawn (TODO #235).
func QcMdpcKeygen(seed []byte) (sup0, sup1 []int, h0, h1, hPub *big.Int) {
	r, d := QcMdpcR, QcMdpcD
	var seedInt *big.Int
	if seed == nil {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			log.Fatalf("QcMdpcKeygen: %s", err)
		}
		seedInt = new(big.Int).SetBytes(buf)
	} else {
		seedInt = new(big.Int).SetBytes(seed)
	}
	prf := newQcMdpcPrf(seedInt)
	for {
		sup0 = prf.sparseSupport(r, d, nil)
		sup1 = prf.sparseSupport(r, d, nil)
		// Weak-key screen — before the inversion, the expensive half of a draw.
		if !QcMdpcKeyIsStrong(sup0, sup1) {
			continue
		}
		h0 = supportToPoly(sup0)
		h1 = supportToPoly(sup1)
		inv, ok := QcMdpcInv(h0)
		if !ok {
			continue
		}
		hPub = QcMdpcMul(h1, inv)
		return sup0, sup1, h0, h1, hPub
	}
}

func supportToPoly(sup []int) *big.Int {
	p := new(big.Int)
	for _, j := range sup {
		p.SetBit(p, j, 1)
	}
	return p
}

// QcMdpcEncap encapsulates with BIKE's transform (TODO #447) and returns
// (c0, c1, K):  m = the PRF's first 32 bytes; (e0, e1) = H(m);
// c0 = e0 + e1·h_pub;  c1 = m XOR L(e0, e1);  K = K(m, c0, c1).
// The sender chooses m, not e, which is what lets decapsulation check
// H(m') = e' (TODO #445's finding).
func QcMdpcEncap(hPub *big.Int, seed []byte) (syn *big.Int, c1 []byte, K []byte) {
	var seedInt *big.Int
	if seed == nil {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			log.Fatalf("QcMdpcEncap: %s", err)
		}
		seedInt = new(big.Int).SetBytes(buf)
	} else {
		seedInt = new(big.Int).SetBytes(seed)
	}
	prf := newQcMdpcPrf(seedInt)
	m := make([]byte, QcMdpcMBytes)
	for k := 0; k < QcMdpcMBytes; k += 4 {
		binary.BigEndian.PutUint32(m[k:], uint32(prf.word(4)))
	}
	e0, e1, supE1 := qcMdpcFoH(m)
	// hPub * e1 through the SPARSE helper: QcMdpcMul loops over its second
	// argument, so QcMdpcMul(e1, hPub) walked hPub's ~6162 set bits where the
	// support has ~t/2 = 67 entries.  Bit-identical, convolution commuting
	// (TODO #332).
	syn = new(big.Int).Xor(e0, qcpMulSparse(hPub, supE1, QcMdpcR))
	c1 = xorBytes32(m, QcMdpcFoL(e0, e1))
	K = QcMdpcFoK(m, syn, c1)
	return syn, c1, K
}

// putLE writes v as little-endian into buf (len(buf) bytes).
func putLE(buf []byte, v *big.Int) {
	be := v.Bytes()
	for i := 0; i < len(be); i++ {
		buf[i] = be[len(be)-1-i]
	}
}

// ── Bit-sliced unsatisfied-parity counters (TODO #330) ──
//
// TODO #276 rewrote the BGF decoder's UPC pass bit-sliced in PYTHON and its own
// checklist said "first".  There was never a second: C, Go and Java carried the
// per-position O(r*d) loop in the deployed BIKE-128 KEM -- here a
// `s.Bit((j+k)%r)` inside QcMdpcD * QcMdpcR = 874 933 iterations per plane per
// decoder iteration, each one a modulo plus a big.Int method call.  This is
// that rewrite, ported from the Python rather than redesigned (#294's and
// #296's precedent: adopt the port that is correct).
//
// Plane i holds bit i of EVERY position's counter, so one carry-save add per
// support element replaces r separate increments.

// qcmdpcPlanes is the plane count, sized from d rather than fixed: TODO #276's
// Python used four planes, which saturate at 15 -- exactly the RETIRED d -- and
// are silently wrong at 71.  A saturating counter produces a smaller UPC, i.e.
// fewer flips and a higher DFR, with nothing to observe.
func qcmdpcPlanes(d int) int {
	nb := bits.Len(uint(d))
	if nb < 4 {
		nb = 4
	}
	return nb
}

// qcmdpcCounters returns upc[j] = sum over k in sup of s[(j+k) % r], for every
// j at once, as nb bitplanes.  Bit j of (s >> k | s << (r-k)) is bit (j+k)%r of
// s, which is the whole trick: the r reads of one support element become one
// rotation.
func qcmdpcCounters(s *big.Int, sup []int, r int, full *big.Int, nb int) []*big.Int {
	c := make([]*big.Int, nb)
	for i := range c {
		c[i] = new(big.Int)
	}
	v, cy := new(big.Int), new(big.Int)
	hi := new(big.Int)
	for _, k := range sup {
		if k == 0 {
			v.Set(s)
		} else {
			v.Rsh(s, uint(k))
			hi.Lsh(s, uint(r-k))
			v.Or(v, hi)
			v.And(v, full)
		}
		for i := 0; i < nb; i++ {
			cy.And(c[i], v)
			c[i].Xor(c[i], v)
			v, cy = cy, v
			if v.Sign() == 0 {
				break
			}
		}
	}
	return c
}

// qcmdpcMaskGe returns the mask whose bit j is set iff the counter at position
// j is >= th, compared MSB first across the planes.
//
// Total rather than merely correct over the reachable range: at BIKE-128 the
// threshold rule tops out at 99, but a th outside [1, 2^nb) would otherwise be
// read modulo 2^nb.  The same two guards are in all four ports so the
// representation cannot diverge on an unreachable input.
func qcmdpcMaskGe(c []*big.Int, full *big.Int, th, nb int) *big.Int {
	if th <= 0 {
		return new(big.Int).Set(full)
	}
	if th >= 1<<uint(nb) {
		return new(big.Int)
	}
	gt := new(big.Int)
	eq := new(big.Int).Set(full)
	t := new(big.Int)
	for i := nb - 1; i >= 0; i-- {
		if (th>>uint(i))&1 == 1 {
			eq.And(eq, c[i])
		} else {
			t.And(eq, c[i])
			gt.Or(gt, t)
			eq.AndNot(eq, c[i])
		}
	}
	return gt.Or(gt, eq)
}

// QcMdpcBgfDecode runs the Black-Gray-Flip decoder.  Returns (e0, e1, ok).
func QcMdpcBgfDecode(synPub *big.Int, sup0, sup1 []int) (*big.Int, *big.Int, bool) {
	r, d, nbIter := QcMdpcR, QcMdpcD, QcMdpcNbIter
	full := bitArrayMask(r)
	nb := qcmdpcPlanes(d)
	s := qcpMulSparse(synPub, sup0, r)
	e0 := new(big.Int)
	e1 := new(big.Int)
	thFloor := (d+1)/2 + 1 // = 37; BIKE's masked-pass floor

	// FIXED ITERATION COUNT (TODO #448): no early exit when s reaches 0.  The
	// early exit made the iteration count, and so the time, separate a decode
	// success from a failure -- the GJS reaction signal (TODO #330).  Removing
	// it changes no output: once s = 0 every counter is 0, below the floor of
	// QcMdpcThMin = 36, so no later pass flips anything.
	for it := 0; it < nbIter; it++ {
		// BIKE L1: th = max(floor(slope·|s| + offset), QcMdpcThMin).  The
		// threshold falls as the syndrome thins, which is the whole
		// difference from the rule this replaced: that one was a constant in
		// d and stalled once the remaining syndrome could no longer meet it.
		synWeight := 0
		for _, w := range s.Bits() {
			synWeight += bits.OnesCount(uint(w))
		}
		th := int(QcMdpcThSlope*float64(synWeight) + QcMdpcThOffset)
		if th < QcMdpcThMin {
			th = QcMdpcThMin
		}
		// Black (>=th) and gray (>=th-tau, excluding black) as MASKS rather
		// than position lists.  Both are read off the syndrome BEFORE any
		// flip in either group is applied, exactly as the per-position
		// version built its upc array once and then walked it.
		c0 := qcmdpcCounters(s, sup0, r, full, nb)
		c1 := qcmdpcCounters(s, sup1, r, full, nb)
		black0 := qcmdpcMaskGe(c0, full, th, nb)
		black1 := qcmdpcMaskGe(c1, full, th, nb)
		gray0 := qcmdpcMaskGe(c0, full, th-QcMdpcTau, nb)
		gray0.AndNot(gray0, black0)
		gray1 := qcmdpcMaskGe(c1, full, th-QcMdpcTau, nb)
		gray1.AndNot(gray1, black1)

		// A whole group's flips in one multiply.  Not an approximation: each
		// flip at j contributes ROL(h_b, j) to the syndrome and XOR is
		// commutative, so the group's contribution is h_b times the OR of its
		// positions -- which is what qcpMulSparse of the mask computes.
		e0.Xor(e0, black0)
		s.Xor(s, qcpMulSparse(black0, sup0, r))
		e1.Xor(e1, black1)
		s.Xor(s, qcpMulSparse(black1, sup1, r))

		if it == 0 {
			// BGF: re-check black then gray with thFloor.
			for _, g := range [][2]*big.Int{{black0, black1}, {gray0, gray1}} {
				f0 := qcmdpcMaskGe(qcmdpcCounters(s, sup0, r, full, nb), full, thFloor, nb)
				f1 := qcmdpcMaskGe(qcmdpcCounters(s, sup1, r, full, nb), full, thFloor, nb)
				k0 := f0.And(f0, g[0])
				k1 := f1.And(f1, g[1])
				e0.Xor(e0, k0)
				s.Xor(s, qcpMulSparse(k0, sup0, r))
				e1.Xor(e1, k1)
				s.Xor(s, qcpMulSparse(k1, sup1, r))
			}
		}
	}
	if s.Sign() != 0 {
		return nil, nil, false
	}
	return e0, e1, true
}

// QcMdpcDecapBgf decapsulates — BIKE's FO transform with implicit rejection
// (TODO #235 Part 2; transform since TODO #447).
//
// It always returns a key.  The decoder recovers e' from c0 = syn,
// m' = c1 XOR L(e'), and the key is K(m', c0, c1) only if the decoder succeeded
// AND H(m') = e'; otherwise it is K(z, c0, c1), a pseudorandom function of the
// private key and the ciphertext.  The caller cannot tell the two apart, which
// is what removes the GJS reaction oracle of TODO #218 §5.  A DFR event
// surfaces as a shared secret the peer disagrees with.
//
// Rigidity check.  Decoder success is the re-encryption identity on c0:
// QcMdpcBgfDecode succeeds only when e0·h0 + e1·h1 == c0·h0, and h0 is
// invertible by construction, so that holds iff e0 + e1·hPub == c0.
// H(m') = e' is the rest of FO's re-encryption.  Before TODO #447 only
// wt(e') = t was checked, and a sender could pick any decodable e.  H(m') has
// weight t, so the weight check is subsumed.
//
// Callers that genuinely need the failure signal — the analysis scripts and the
// DFR measurements — must call QcMdpcBgfDecode directly.
func QcMdpcDecapBgf(syn *big.Int, c1 []byte, sup0, sup1 []int) []byte {
	if len(c1) != QcMdpcMBytes {
		log.Fatalf("QcMdpcDecapBgf: c1 is %d bytes, expected %d", len(c1), QcMdpcMBytes)
	}
	if e0, e1, ok := QcMdpcBgfDecode(syn, sup0, sup1); ok {
		m2 := xorBytes32(c1, QcMdpcFoL(e0, e1))
		g0, g1, _ := qcMdpcFoH(m2)
		if g0.Cmp(e0) == 0 && g1.Cmp(e1) == 0 {
			return QcMdpcFoK(m2, syn, c1)
		}
	}
	return QcMdpcFoK(qcMdpcZSeed(sup0, sup1), syn, c1)
}

// bitCount is the Hamming weight of a non-negative big.Int.
func bitCount(v *big.Int) int {
	n := 0
	for _, w := range v.Bits() {
		n += bits.OnesCount(uint(w))
	}
	return n
}

// ---------------------------------------------------------------------------
// HPKE-RNL-KEM — a Saber-style LWR KEM on HKEX-RNL's ring (TODO #455, v22.1.0)
//
// SPEC.md §9.5 is normative; SecurityProofs-10.md §11.99 the analysis.  The
// Python suite's rnl_kem_* is the reference; KAT/operation_replay.json pins all
// four ports to it.  p = 1024 and T = 8 rather than the key exchange's 4096:
// one-bit encryption against q/4 affords the coarser rounding, bounded below
// 2^-307 per ciphertext (rnl_kem_lwr.py §3).  Tags 0x16 G, 0x17 H, 0x18 KDF,
// 0x19 the expander (TODO #450's rule).  Decapsulation selects the KDF input
// by mask and compares ciphertexts with crypto/subtle (TODO #448's rule).
// ---------------------------------------------------------------------------

const (
	RnlKemP         = 1024
	RnlKemT         = 8
	rnlKemPBits     = 10
	rnlKemTBits     = 3
	RnlKemMBits     = 256
	RnlKemSeedBytes = 32
	RnlKemUBytes    = RnlN * rnlKemPBits / 8                       // 1280
	RnlKemPKBytes   = RnlKemSeedBytes + RnlKemUBytes                 // 1312
	RnlKemCTBytes   = RnlKemUBytes + RnlKemMBits*rnlKemTBits/8       // 1376
	RnlKemSKBytes   = 64

	rnlKemDsG = 0x16
	rnlKemDsH = 0x17
	rnlKemDsK = 0x18
	rnlKemDsX = 0x19
)

// rnlKemXBlock: X(dom, seed) block i = HFSCX-256-DS(0x19, dom || seed || i_be32).
func rnlKemXBlock(dom byte, seed []byte, i uint32) []byte {
	in := make([]byte, 0, 1+len(seed)+4)
	in = append(in, dom)
	in = append(in, seed...)
	in = binary.BigEndian.AppendUint32(in, i)
	return Hfscx256DS(rnlKemDsX, in, nil)
}

// rnlKemUniform: a in R_q, 17-bit windows of 3 bytes, ten per block, kept when < q.
func rnlKemUniform(seedA []byte) []int {
	out := make([]int, 0, RnlN)
	for ctr := uint32(0); len(out) < RnlN; ctr++ {
		blk := rnlKemXBlock(0x00, seedA, ctr)
		for j := 0; j < 30 && len(out) < RnlN; j += 3 {
			v := (int(blk[j])<<16 | int(blk[j+1])<<8 | int(blk[j+2])) & 0x1FFFF
			if v < RnlQ {
				out = append(out, v)
			}
		}
	}
	return out
}

// rnlKemCbd1: CBD(1) from a seed, n/4 stream bytes in _rnl_cbd_poly's layout.
func rnlKemCbd1(seed []byte) []int {
	raw := make([]byte, 0, RnlN/4)
	for ctr := uint32(0); len(raw) < RnlN/4; ctr++ {
		raw = append(raw, rnlKemXBlock(0x01, seed, ctr)...)
	}
	s := make([]int, RnlN)
	for i := range s {
		off := uint(i&3) * 2
		a := int(raw[i>>2]>>off) & 1
		b := int(raw[i>>2]>>(off+1)) & 1
		s[i] = (a - b + RnlQ) % RnlQ
	}
	return s
}

func rnlKemPack(c []int, bits int) []byte {
	out := make([]byte, len(c)*bits/8)
	for i, v := range c {
		for k := 0; k < bits; k++ {
			pos := i*bits + k
			out[pos>>3] |= byte((v>>k)&1) << (pos & 7)
		}
	}
	return out
}

func rnlKemUnpack(in []byte, count, bits int) []int {
	c := make([]int, count)
	for i := range c {
		for k := 0; k < bits; k++ {
			pos := i*bits + k
			c[i] |= int(in[pos>>3]>>(pos&7)&1) << k
		}
	}
	return c
}

func rnlKemH(data []byte) []byte { return Hfscx256DS(rnlKemDsH, data, nil) }

func rnlKemKdf(x, ct []byte) []byte {
	return Hfscx256DS(rnlKemDsK, append(append([]byte{}, x...), rnlKemH(ct)...), nil)
}

func rnlKemG(m, hpk []byte) (kbar, r []byte) {
	in := append(append([]byte{0x00}, m...), hpk...)
	kbar = Hfscx256DS(rnlKemDsG, in, nil)
	in[0] = 0x01
	r = Hfscx256DS(rnlKemDsG, in, nil)
	return
}

// rnlKemDerive returns (pk, s) from the 32-byte key seed d.
func rnlKemDerive(d []byte) ([]byte, []int) {
	seedA := Hfscx256DS(rnlKemDsX, append([]byte{0x02}, d...), nil)
	sigma := Hfscx256DS(rnlKemDsX, append([]byte{0x03}, d...), nil)
	s := rnlKemCbd1(sigma)
	b := RnlRound(RnlPolyMul(rnlKemUniform(seedA), s, RnlQ, RnlN), RnlQ, RnlKemP)
	return append(seedA, rnlKemPack(b, rnlKemPBits)...), s
}

func rnlKemEncrypt(pk, m, r []byte) []byte {
	b := rnlKemUnpack(pk[RnlKemSeedBytes:], RnlN, rnlKemPBits)
	s2 := rnlKemCbd1(r)
	u := RnlRound(RnlPolyMul(rnlKemUniform(pk[:RnlKemSeedBytes]), s2, RnlQ, RnlN), RnlQ, RnlKemP)
	w := RnlPolyMul(RnlLift(b, RnlKemP, RnlQ), s2, RnlQ, RnlN)
	v := make([]int, RnlKemMBits)
	for i := range v {
		bit := int(m[i>>3]>>(i&7)) & 1
		x := (w[i] + bit*((RnlQ+1)/2)) % RnlQ
		v[i] = (x*RnlKemT + RnlQ/2) / RnlQ % RnlKemT
	}
	return append(rnlKemPack(u, rnlKemPBits), rnlKemPack(v, rnlKemTBits)...)
}

// RnlKemKeygenDet derives (pk, sk) from explicit 32-byte seeds d and z.
func RnlKemKeygenDet(d, z []byte) (pk, sk []byte) {
	if len(d) != 32 || len(z) != 32 {
		panic("RnlKemKeygenDet: d and z are 32 bytes each")
	}
	pk, _ = rnlKemDerive(d)
	sk = append(append([]byte{}, d...), z...)
	return
}

// RnlKemKeygen draws d and z from crypto/rand.
func RnlKemKeygen() (pk, sk []byte) {
	dz := make([]byte, 64)
	if _, err := rand.Read(dz); err != nil {
		log.Fatalf("RnlKemKeygen: %v", err)
	}
	return RnlKemKeygenDet(dz[:32], dz[32:])
}

// RnlKemEncapDet encapsulates under an explicit 32-byte message m (KATs).
func RnlKemEncapDet(pk, m []byte) (ct, K []byte, err error) {
	if len(pk) != RnlKemPKBytes {
		return nil, nil, fmt.Errorf("RnlKemEncap: public key is %d bytes, expected %d", len(pk), RnlKemPKBytes)
	}
	if len(m) != 32 {
		return nil, nil, fmt.Errorf("RnlKemEncap: m is %d bytes, expected 32", len(m))
	}
	kbar, r := rnlKemG(m, rnlKemH(pk))
	ct = rnlKemEncrypt(pk, m, r)
	return ct, rnlKemKdf(kbar, ct), nil
}

// RnlKemEncap draws m from crypto/rand.
func RnlKemEncap(pk []byte) (ct, K []byte, err error) {
	m := make([]byte, 32)
	if _, err := rand.Read(m); err != nil {
		return nil, nil, err
	}
	return RnlKemEncapDet(pk, m)
}

// RnlKemDecap decapsulates with implicit rejection: it always returns a key,
// KDF(z, H(ct)) for a ciphertext that does not re-encrypt to itself.
func RnlKemDecap(sk, ct []byte) ([]byte, error) {
	if len(sk) != RnlKemSKBytes {
		return nil, fmt.Errorf("RnlKemDecap: private key is %d bytes, expected %d", len(sk), RnlKemSKBytes)
	}
	if len(ct) != RnlKemCTBytes {
		return nil, fmt.Errorf("RnlKemDecap: ciphertext is %d bytes, expected %d", len(ct), RnlKemCTBytes)
	}
	pk, s := rnlKemDerive(sk[:32])
	u := RnlLift(rnlKemUnpack(ct[:RnlKemUBytes], RnlN, rnlKemPBits), RnlKemP, RnlQ)
	v := RnlLift(rnlKemUnpack(ct[RnlKemUBytes:], RnlKemMBits, rnlKemTBits), RnlKemT, RnlQ)
	w := RnlPolyMul(u, s, RnlQ, RnlN)
	m := make([]byte, 32)
	for i := 0; i < RnlKemMBits; i++ {
		x := int32((v[i] - w[i] + RnlQ) % RnlQ)
		// bit 1 iff q/4 <= x <= q - q/4 (|centred x| >= q/4), branch-free
		bit := ((uint32(x-RnlQ/4) | uint32(RnlQ-RnlQ/4-x)) >> 31) ^ 1
		m[i>>3] |= byte(bit) << (i & 7)
	}
	kbar, r := rnlKemG(m, rnlKemH(pk))
	ct2 := rnlKemEncrypt(pk, m, r)
	eq := subtle.ConstantTimeCompare(ct, ct2)
	x := make([]byte, 32)
	subtle.ConstantTimeCopy(1, x, sk[32:])
	subtle.ConstantTimeCopy(eq, x, kbar)
	return rnlKemKdf(x, ct), nil
}
