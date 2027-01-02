// src/go/cli/herradura_cli.go — Go CLI for the Herradura Cryptographic Suite
//
// Usage:
//   herradura_go genpkey  --algo hkex-gf  --bits 256 --out alice.pem
//   herradura_go pkey     --in alice.pem   --pubout  --out alice_pub.pem
//   herradura_go kex      --algo hkex-gf   --our alice.pem --their bob_pub.pem --out sk.pem
//   herradura_go enc      --algo hske      --key sk.pem --in msg.bin --out ct.pem
//   herradura_go dec      --algo hske      --key sk.pem --in ct.pem  --out plain.bin
//   herradura_go enc      --algo hske-duplex --key sk.pem --in msg.bin --ad hdr --out ct.pem
//   herradura_go dec      --algo hske-duplex --key sk.pem --in ct.pem  --ad hdr --out plain.bin
//   herradura_go sign     --algo hpks      --key priv.pem --in msg.bin --out sig.pem
//   herradura_go verify   --algo hpks      --pubkey pub.pem --in msg.bin --sig sig.pem
//   herradura_go dgst     --in file.bin                       # hex to stdout
//   herradura_go dgst     --algo hfscx-256 --in file.bin --out d.pem
//   herradura_go rand     --seed seed.bin --bytes 64 --hex     # deterministic bytes
//
// HKEX-RNL (2-round):
//   herradura_go kex --algo hkex-rnl --their alice_pub.pem --out resp.pem
//     (responder: NO --our, and one is refused -- TODO #456.  Its RNL private key
//      is sampled for this handshake and discarded with it.)
//   herradura_go kex --algo hkex-rnl --our alice.pem --their resp.pem    --out sk.pem
//
// hybrid-rnl-stern (2-round; TODO #167, port of TODO #162):
//   herradura_go kex --algo hybrid-rnl-stern --their alice_pub.pem \
//       --their-kem alice_kem_pub.pem --out resp.pem
//   herradura_go kex --algo hybrid-rnl-stern --our alice.pem --their resp.pem \
//       --our-kem alice_kem.pem --out sk.pem
package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	. "herradurakex/herradura"
)

// ── Bounds on PEM fields that size an allocation (TODO #240) ────────────────
//
// TODO #239 range-checked these fields in the C CLI and stopped there, so every
// reader below was still multiplying counts straight off the wire into a
// make([]byte, ...).  A four-byte edit to a signature became
// "fatal error: out of memory" with a goroutine dump rather than a diagnostic,
// and — because these are the same wire fields the C reader now refuses — a
// disagreement between the two CLIs about what a valid artifact is.
//
// Reject rather than clamp, and reject inside the reader: verify's own
// "signature ring size != provided members" check runs after the allocation it
// was meant to guard.
const (
	ringMaxK  = 1024    // herradura_cli.c RING_MAX_K == RingMaxMembers (TODO #415)
	xmssMaxH  = 20      // herradura_cli.c XMSS_MAX_H; genpkey's --xmss-height cap
	sternMaxN = 256     // the widest short-form Stern instance
)

// bounded returns v, or exits 1 if it falls outside [lo, hi].  `what` names the
// field as the wire calls it and `where` is the subcommand, so the message
// shape matches the C CLI's.
func bounded(v, lo, hi int, what, where string) int {
	if v < lo || v > hi {
		fmt.Fprintf(os.Stderr, "%s: %s is %d (expected %d..%d)\n", where, what, v, lo, hi)
		hkxExit(1)
	}
	return v
}

// boundedN bounds a wire-supplied bit width: a multiple of 8, at least 16, no
// wider than the suite's own key width.
//
// The floor was 8 until TODO #314 pass 3 and is now BITARRAY.md §2's: fscx
// reads the octet on both sides of every position and degenerates below two
// octets, so a one-octet BitArray is not representable in any converted port
// and KAT/bitarray.json pins nbits = 8 as E_WIDTH.  No writer here emits a
// narrower Stern instance either -- sternT(8) is 0, a degenerate error weight --
// so this refuses an artifact that was never valid, rather than carrying it
// into a width the type cannot hold.
func boundedN(v int, where string) int {
	v = bounded(v, 16, sternMaxN, "n", where)
	if v%8 != 0 {
		fmt.Fprintf(os.Stderr, "%s: n is %d (expected a multiple of 8)\n", where, v)
		hkxExit(1)
	}
	return v
}

// gfWidth bounds a wire-supplied width for the classical GF(2^n) algorithms:
// it must be one of the widths BITARRAY.md §4.6 lists a primitive polynomial
// for.  Before TODO #314 pass 3 every one of these call sites read
// `poly := GfPoly[n]; if poly == nil { poly = GfPoly[256] }`, i.e. it kept the
// wire's width and did the arithmetic under the 256-bit polynomial — garbage,
// silently, on an artifact no writer here can produce (genpkey normalises an
// unlisted --bits to 256, so every legitimate classical key is 32, 64, 128 or
// 256).  The width now selects the polynomial, so an unlisted one is E_NO_POLY
// and this refuses it the way TODO #239/#240 refuse every other wire field that
// sizes a computation.
func gfWidth(v int, where string) int {
	switch v {
	case 32, 64, 128, 256:
		return v
	}
	fmt.Fprintf(os.Stderr, "%s: n is %d (expected 32, 64, 128 or 256)\n", where, v)
	hkxExit(1)
	return 0
}

// wireInt decodes a DER INTEGER's value bytes as a non-negative int, refusing
// anything too wide to be a count.  bytesToInt goes through Int64 and would
// silently truncate; a 2^64 round count must be rejected, not wrapped to 0.
func wireInt(b []byte, what, where string) int {
	if len(b) == 0 || len(b) > 4 {
		fmt.Fprintf(os.Stderr, "%s: %s is not a valid count (%d-byte field)\n",
			where, what, len(b))
		hkxExit(1)
	}
	return bytesToInt(b)
}

// rnlWireN bounds a wire-supplied HKEX-RNL ring dimension: a power of two from
// 8 to the deployed RnlN (TODO #367).  It sizes every polynomial unpacked
// after it, so an unbounded one panicked or ran the process out of memory.
// C reads the same range (rnl_key_n, TODO #383 stage 4).
func rnlWireN(b []byte, where string) int {
	v := bounded(wireInt(b, "ring dimension n", where), 8, RnlN, "ring dimension n", where)
	if v&(v-1) != 0 {
		fmt.Fprintf(os.Stderr, "%s: ring dimension n is %d (expected a power of two)\n", where, v)
		hkxExit(1)
	}
	return v
}

// sternWireN bounds a wire-supplied Stern / HPKE-Stern key width (TODO #367).
// rnlSameRing refuses a peer artifact whose ring dimension is not ours.  Go
// used to read only its own key's n and ignore the peer's (TODO #367); Python
// and Java refused the mismatch, and C does (rnl_same_ring).
func rnlSameRing(ours int, theirs []byte, where string) {
	if t := rnlWireN(theirs, where); t != ours {
		fmt.Fprintf(os.Stderr, "%s: ring size mismatch (ours=%d, theirs=%d)\n", where, ours, t)
		hkxExit(1)
	}
}

func sternWireN(b []byte, where string) int {
	return boundedSternN(wireInt(b, "n", where), where)
}

// boundedSternN is boundedN for a Stern-F code length, which may also be the
// long form's N = 2304 (TODO #382 stage 2).
func boundedSternN(v int, where string) int {
	if v == SternLongN {
		return v
	}
	return boundedN(v, where)
}

// sternMsg is the signed message: min(n, 256) bits of the (pre-hashed) input.
func sternMsg(in []byte, n int) *BitArray {
	w := n
	if w > 256 {
		w = 256
	}
	return NewBitArray(w, new(big.Int).SetBytes(msgPad(in, w/8)))
}

// sternLField is a long-form key / signature field at exactly n/8 bytes.
func sternLField(b []byte, n int, what, where string) []byte {
	return fitBytes(b, n/8, what, where)
}

// checkDerItemsExact reports a shared-label artifact (CIPHERTEXT, SIGNATURE)
// whose item count is not the one this algorithm's decoder reads (TODO #367).
func checkDerItemsExact(label string, ints [][]byte, want int) error {
	return fmt.Errorf("malformed PEM '%s': %d DER items, expected %d", label, len(ints), want)
}

// wireIntZ is wireInt for a field whose legitimate value may be 0, which DER
// carries as an empty INTEGER body here (leading zero bytes are stripped).
func wireIntZ(b []byte, what, where string) int {
	if len(b) == 0 {
		return 0
	}
	return wireInt(b, what, where)
}

// fitBytes returns a wire integer's bytes right-aligned in a width-byte field,
// or refuses it when it does not fit.  big.Int.FillBytes PANICS on an
// oversized value, which is what a crafted field reached before TODO #367.
func fitBytes(b []byte, width int, what, where string) []byte {
	v := new(big.Int).SetBytes(b)
	if (v.BitLen()+7)/8 > width {
		fmt.Fprintf(os.Stderr, "%s: %s is %d bytes (expected at most %d)\n",
			where, what, (v.BitLen()+7)/8, width)
		hkxExit(1)
	}
	return v.FillBytes(make([]byte, width))
}

// ── PEM label constants (must match Python and C exactly) ───────────────────

const (
	lblHkexGFPriv    = "HERRADURA HKEX-GF PRIVATE KEY"
	lblHkexRNLPriv   = "HERRADURA HKEX-RNL PRIVATE KEY"
	lblHpksPriv      = "HERRADURA HPKS PRIVATE KEY"
	lblHpksNLPriv    = "HERRADURA HPKS-NL PRIVATE KEY"
	lblHpkePriv      = "HERRADURA HPKE PRIVATE KEY"
	lblHpkeNLPriv    = "HERRADURA HPKE-NL PRIVATE KEY"
	lblHpkeNL3Priv   = "HERRADURA HPKE-NL3 PRIVATE KEY" // TODO #255
	lblHpksSternPriv = "HERRADURA HPKS-STERN PRIVATE KEY"
	lblHpkeSternPriv = "HERRADURA HPKE-STERN PRIVATE KEY"

	lblHkexGFPub    = "HERRADURA HKEX-GF PUBLIC KEY"
	lblHkexRNLPub   = "HERRADURA HKEX-RNL PUBLIC KEY"
	lblHpksPub      = "HERRADURA HPKS PUBLIC KEY"
	lblHpksNLPub    = "HERRADURA HPKS-NL PUBLIC KEY"
	lblHpkePub      = "HERRADURA HPKE PUBLIC KEY"
	lblHpkeNLPub    = "HERRADURA HPKE-NL PUBLIC KEY"
	lblHpkeNL3Pub   = "HERRADURA HPKE-NL3 PUBLIC KEY"
	lblHpksSternPub = "HERRADURA HPKS-STERN PUBLIC KEY"
	lblHpkeSternPub = "HERRADURA HPKE-STERN PUBLIC KEY"

	lblKemPriv = "HERRADURA HPKE-STERN-KEM PRIVATE KEY"
	lblKemPub  = "HERRADURA HPKE-STERN-KEM PUBLIC KEY"

	// TODO #455: HPKE-RNL-KEM, the LWR KEM on HKEX-RNL's ring
	lblRkemPriv = "HERRADURA HPKE-RNL-KEM PRIVATE KEY"
	lblRkemPub  = "HERRADURA HPKE-RNL-KEM PUBLIC KEY"
	lblRkemCT   = "HERRADURA HPKE-RNL-KEM CIPHERTEXT"

	lblHpksWotsPriv = "HERRADURA HPKS-WOTS PRIVATE KEY"
	lblHpksWotsPub  = "HERRADURA HPKS-WOTS PUBLIC KEY"
	lblHpksWotsSig  = "HERRADURA HPKS-WOTS SIGNATURE"
	lblHpksXmssPriv = "HERRADURA HPKS-XMSS PRIVATE KEY"
	lblHpksXmssPub  = "HERRADURA HPKS-XMSS PUBLIC KEY"
	lblHpksXmssSig  = "HERRADURA HPKS-XMSS SIGNATURE"
	lblRingSig      = "HERRADURA HPKS-RING-V2 SIGNATURE" // TODO #415
	lblRingSigV1    = "HERRADURA HPKS-RING SIGNATURE"    // the forgeable v1; refused

	lblSession    = "HERRADURA SESSION KEY"
	lblRnlResp    = "HERRADURA HKEX-RNL RESPONSE"
	lblHybridResp = "HERRADURA HYBRID-RNL-STERN RESPONSE"
	lblCT      = "HERRADURA CIPHERTEXT"
	lblSig     = "HERRADURA SIGNATURE"
	lblDigest  = "HERRADURA DIGEST"
	lblHdrbg   = "HERRADURA HDRBG STATE"

	lblZkpRnlProof = "HERRADURA ZKP-RNL PROOF"
	lblZkpNlPriv   = "HERRADURA ZKP-NL PRIVATE KEY"
	lblZkpNlPub    = "HERRADURA ZKP-NL PUBLIC KEY"
	lblZkpNlProof  = "HERRADURA ZKP-NL PROOF"
	lblZkpNlPpSig  = "HERRADURA ZKP-NL-PP SIGNATURE"

	lblOprfPriv   = "HERRADURA OPRF PRIVATE KEY"
	lblOprfState  = "HERRADURA OPRF CLIENT STATE"
	lblOprfEval   = "HERRADURA OPRF EVALUATION"
	lblPakeRecord = "HERRADURA PAKE RECORD"

	lblHpkstCommit    = "HERRADURA HPKST COMMITMENT"
	lblHpkstNonce     = "HERRADURA HPKST NONCE"
	lblHpkstAggregate = "HERRADURA HPKST AGGREGATE"
	lblHpkstPartial   = "HERRADURA HPKST PARTIAL"
	lblHpkstSig       = "HERRADURA HPKST SIGNATURE"

	lblHcredPriv  = "HERRADURA HCRED PRIVATE KEY"
	lblHcredPub   = "HERRADURA HCRED PUBLIC KEY"
	lblHcredCred  = "HERRADURA HCRED CREDENTIAL"
	lblHcredProof = "HERRADURA HCRED PROOF"
)

var privToAlgo = map[string]string{
	lblHkexGFPriv:    "hkex-gf",
	lblHkexRNLPriv:   "hkex-rnl",
	lblHpksPriv:      "hpks",
	lblHpksNLPriv:    "hpks-nl",
	lblHpkePriv:      "hpke",
	lblHpkeNLPriv:    "hpke-nl",
	lblHpkeNL3Priv:   "hpke-nl3",
	lblHpksSternPriv: "hpks-stern",
	lblHpkeSternPriv: "hpke-stern",
	lblKemPriv:       "hpke-stern-kem",
	lblRkemPriv:      "hpke-rnl-kem",
	lblHpksWotsPriv:  "hpks-wots",
	lblHpksXmssPriv:  "hpks-xmss",
	lblOprfPriv:      "oprf", // pkey --text only (TODO #374)
}

var algoToPrivLbl = map[string]string{
	"hkex-gf":    lblHkexGFPriv,
	"hkex-rnl":   lblHkexRNLPriv,
	"hpks":       lblHpksPriv,
	"hpks-nl":    lblHpksNLPriv,
	"hpke":       lblHpkePriv,
	"hpke-nl":    lblHpkeNLPriv,
	"hpke-nl3":   lblHpkeNL3Priv,
	"hpks-stern": lblHpksSternPriv,
	"hpke-stern": lblHpkeSternPriv,
	"hpks-wots":  lblHpksWotsPriv,
	"hpks-xmss":  lblHpksXmssPriv,
}

var algoToPubLbl = map[string]string{
	"hkex-gf":    lblHkexGFPub,
	"hkex-rnl":   lblHkexRNLPub,
	"hpks":       lblHpksPub,
	"hpks-nl":    lblHpksNLPub,
	"hpke":       lblHpkePub,
	"hpke-nl":    lblHpkeNLPub,
	"hpke-nl3":   lblHpkeNL3Pub,
	"hpks-stern": lblHpksSternPub,
	"hpke-stern": lblHpkeSternPub,
	"hpks-wots":  lblHpksWotsPub,
	"hpks-xmss":  lblHpksXmssPub,
}

var classicalAlgos = map[string]bool{
	"hkex-gf": true, "hpks": true, "hpks-nl": true,
	"hpke": true, "hpke-nl": true, "hpke-nl3": true,
}

var sternAlgos = map[string]bool{
	"hpks-stern": true, "hpke-stern": true,
}

// ── I/O helpers ──────────────────────────────────────────────────────────────

func readFile(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

// pkeyCheckOnly: pkey --encrypt (TODO #487) runs pkey --pubout to refuse a key
// --pubout would refuse, and nothing is written while it is set.
var pkeyCheckOnly bool

func writeString(path, s string) error {
	if pkeyCheckOnly {
		return nil
	}
	if path == "-" {
		_, err := fmt.Fprint(os.Stdout, s)
		return err
	}
	return writeOutFile(path, []byte(s), false)
}

func writeBytes(path string, b []byte) error {
	if path == "-" {
		_, err := os.Stdout.Write(b)
		return err
	}
	return writeOutFile(path, b, false)
}

// errOutSymlink is the TODO #417 refusal, worded as in the other three CLIs.
func errOutSymlink(path string) error {
	return fmt.Errorf("%s: is a symbolic link; refusing to write through it (use - for stdout)", path)
}

// writeOutFile writes every output file (TODO #395, #417).  A new file is
// created 0600; an existing regular file is overwritten and keeps its mode, as
// O_CREAT does.  The last path component must not be a symbolic link: following
// one truncated the link's target and left a private key in whatever mode that
// target had (a world-readable file stayed world-readable).  The other CLIs use
// O_NOFOLLOW; syscall.O_NOFOLLOW does not exist on every GOOS this single-file
// build targets, so this is the portable equivalent, race-safe for what
// matters: open WITHOUT O_TRUNC, check that the opened file is the same
// non-link entry the path names (os.SameFile against Lstat), and only then
// truncate and write.  A link swapped in at any point is caught before a byte
// of its target changes.  (A dangling link created in the window between the
// pre-check and the open can still leave an EMPTY file at its target.)
// durable fsyncs before close: the one-time-signature state sidecars need it.
func writeOutFile(path string, b []byte, durable bool) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return errOutSymlink(path)
	}
	// openOutFile: 0600 here, the owner-only DACL and the reparse-point
	// refusal on Windows (TODO #486, herradura_file_windows.go).
	f, err := openOutFile(path)
	if err == errReparsePoint {
		return errOutSymlink(path)
	}
	if err != nil {
		return err
	}
	opened, err1 := f.Stat()
	named, err2 := os.Lstat(path)
	if err1 != nil || err2 != nil || named.Mode()&os.ModeSymlink != 0 || !os.SameFile(opened, named) {
		f.Close()
		return errOutSymlink(path)
	}
	// O_TRUNC's semantics: only a regular file is truncated.  A device such as
	// /dev/null cannot be, and O_TRUNC is ignored for it in the other CLIs.
	if opened.Mode().IsRegular() {
		if err := f.Truncate(0); err != nil {
			f.Close()
			return err
		}
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if durable {
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}

// ─────────────────────────────────────────────────────────────────────────────
// Passphrase-encrypted private-key envelope (TODO #166, ported by TODO #268)
//
// The whole cleartext PEM -- label, base64 and all -- is encrypted as opaque
// bytes, so this composes with every subcommand: decrypt, then feed the exact
// original file to anything.  That is why the envelope carries no algorithm
// field and needs none.
//
//	salt     16 random bytes
//	key      PBKDF2-HFSCX-256(HFSCX-256(passphrase), salt, iterations)
//	nonce    32 random bytes
//	ct, tag  HSKE-NL-AEAD(key, nonce, ad = "", pt = the PEM text)
//	DER      SEQUENCE(salt[16], iterations, nonce[32], ct[pt_len], tag[32], pt_len)
// ─────────────────────────────────────────────────────────────────────────────

const lblEncPriv = "HERRADURA ENCRYPTED PRIVATE KEY"

const pbkdf2SaltBytes = 16

// The envelope is always 256-bit: its key comes from a 32-byte PRF output, not
// from any user-selected width, so it does not follow genpkey --bits.
const envKeyBits = 256

// pbkdf2IterDefault is genpkey --passphrase's PBKDF2-HFSCX-256 count (TODO
// #464): about 1 s on the reference aarch64 SBC, as in C and Java.  It was
// 1000, the pure-Python demo value.  SP 800-132 wants >= 200,000;
// --kdf-iterations opts into that.  The count travels in the PEM, so a reader
// honours whatever the writer chose regardless of its own default -- the
// contract Stern-F's round count has had since TODO #236 -- and Python, whose
// own default stays 1000 with a warning, reads these keys (in ~30 s there).
const pbkdf2IterDefault = 20000

// pbkdf2IterMax is the most any writer may choose, and the most any reader honours.
const pbkdf2IterMax = 100000000

// pbkdf2Hfscx256 is RFC 8018 PBKDF2 with the suite's own HMAC-HFSCX-256 as the
// PRF: a standard, analysed shape rather than a bespoke construction, and
// dependency-free.  Only dklen == 32 (the PRF's native width, hence a single
// block) is ever needed.
func pbkdf2Hfscx256(password, salt []byte, iterations int) []byte {
	// HMAC-HFSCX-256 takes an exactly-32-byte key, so an arbitrary-length
	// password is hashed down first -- standard HMAC over-length-key handling,
	// and identical in all four languages.
	key := Hfscx256(password, nil)
	block := append(append([]byte{}, salt...), 0, 0, 0, 1)
	u := HmacHfscx256(key, block)
	t := append([]byte{}, u...)
	for i := 1; i < iterations; i++ {
		u = HmacHfscx256(key, u)
		for j := range t {
			t[j] ^= u[j]
		}
	}
	return t
}

func encryptPEMText(pemText, passphrase string, iterations int) (string, error) {
	saltBA := NewRandBitArray(pbkdf2SaltBytes * 8)
	salt := saltBA.Bytes()
	nonce := NewRandBitArray(envKeyBits)
	key := NewBitArray(envKeyBits, new(big.Int).SetBytes(pbkdf2Hfscx256([]byte(passphrase), salt, iterations)))
	pt := []byte(pemText)
	ct, tag := HskeNlAeadEncrypt(key, nonce, nil, pt)

	der, err := DerSeqEnc(
		mustDerInt(salt),
		mustDerInt(minimalBE(uint64(iterations))),
		mustDerInt(nonce.Bytes()),
		mustDerInt(ct),
		mustDerInt(tag),
		mustDerInt(minimalBE(uint64(len(pt)))),
	)
	if err != nil {
		return "", err
	}
	return PemWrap(lblEncPriv, der), nil
}

// minimalBE renders v as the shortest big-endian byte string, matching Python's
// der_int(x) with no explicit width (TODO #271).
func minimalBE(v uint64) []byte {
	if v == 0 {
		return []byte{0}
	}
	var b []byte
	for v > 0 {
		b = append([]byte{byte(v & 0xff)}, b...)
		v >>= 8
	}
	return b
}

func mustDerInt(val []byte) []byte {
	b, err := DerIntEnc(val)
	if err != nil {
		die("der", err)
	}
	return b
}

// leftPad restores a fixed-width field that lost leading zero bytes to a
// minimal DER INTEGER encoding (TODO #280).  A field already at or above the
// width is returned unchanged; callers bound the length before calling.
func leftPad(b []byte, width int) []byte {
	if len(b) >= width {
		return b
	}
	out := make([]byte, width)
	copy(out[width-len(b):], b)
	return out
}

// decryptPEMFile recovers the cleartext PEM, or fails -- it never returns
// unverified bytes.
func decryptPEMFile(path, passphrase string) (string, error) {
	// TODO #397: every refusal here reads as the other three CLIs' does after
	// `pkey --decrypt: `.  The file is read here rather than by readRawPEM,
	// whose label text other readers share.
	data, err := readFile(path)
	if err != nil {
		return "", err
	}
	label, body, err := PemUnwrap(string(data))
	if err != nil {
		return "", fmt.Errorf("cannot parse PEM from: %s: %v", path, err) // TODO #398, #400
	}
	if len(body) == 0 {
		return "", fmt.Errorf("cannot parse PEM from: %s", path)
	}
	if label != lblEncPriv {
		return "", fmt.Errorf("expected PEM label '%s', got '%s'", lblEncPriv, label)
	}
	items, enc, err := derParseLabeled(lblEncPriv, body)
	if err != nil {
		return "", err
	}
	if err := checkDerItems(lblEncPriv, items); err != nil {   // TODO #367
		return "", err
	}
	if err := checkDerCaps(lblEncPriv, items, enc); err != nil {   // TODO #372, #373
		return "", err
	}
	salt, iterB, nonceB, ct, tag, ptLenB := items[0], items[1], items[2], items[3], items[4], items[5]
	// The salt, nonce, ciphertext and tag are FIXED-WIDTH byte strings carried
	// as DER INTEGERs, and a DER INTEGER has no leading zero to carry: a field
	// whose first byte is 0x00 encodes one significant byte SHORT, and
	// DerParseSeq's single sign-byte strip cannot put it back.  So a length
	// here is an upper bound to check and then LEFT-PAD from, never an equality
	// to assert.  Asserting it rejected roughly one envelope in 64 -- P(any of
	// four random fields starts with 0x00) -- which Python and Java both read
	// back correctly, because both restore the width from an integer.  TODO #280.
	if len(salt) > pbkdf2SaltBytes || len(nonceB) > envKeyBits/8 || len(tag) > 32 {
		return "", fmt.Errorf("malformed ENCRYPTED PRIVATE KEY envelope (field width)")
	}
	salt = leftPad(salt, pbkdf2SaltBytes)
	nonceB = leftPad(nonceB, envKeyBits/8)
	tag = leftPad(tag, 32)
	if len(iterB) == 0 || len(iterB) > 4 || len(ptLenB) > 8 {
		return "", fmt.Errorf("malformed ENCRYPTED PRIVATE KEY envelope (header width)")
	}
	iterations := 0
	for _, b := range iterB {
		iterations = iterations<<8 | int(b)
	}
	ptLen := 0
	for _, b := range ptLenB {
		ptLen = ptLen<<8 | int(b)
	}
	// Both size work below, so both are bounded before use -- the field class
	// TODO #239/#240/#275 exist over.
	if iterations < 1 || iterations > pbkdf2IterMax {
		return "", fmt.Errorf("iteration count out of range (%d)", iterations)
	}
	// The comparison runs the other way from the pre-TODO-#280 form: the
	// ciphertext is ptLen bytes LEFT-PADDED from len(ct) significant ones, so a
	// shorter field is a leading zero byte and a LONGER one is malformed.
	//
	// That reversal also removes the bound the old form gave for free: with
	// `ptLen > len(ct)` rejected, ptLen could never exceed the ciphertext
	// actually present.  It can now, so it is bounded explicitly against the
	// envelope body -- the ciphertext cannot be longer than the file carrying
	// it -- or a hostile PEM naming 2^62 bytes sizes the allocation below.
	// TODO #239/#240 exist over exactly this.
	if ptLen < 1 || len(ct) > ptLen || ptLen > len(body) {
		return "", fmt.Errorf("declared plaintext length does not match ciphertext")
	}
	ct = leftPad(ct, ptLen)

	key := NewBitArray(envKeyBits, new(big.Int).SetBytes(pbkdf2Hfscx256([]byte(passphrase), salt, iterations)))
	nonce := NewBitArray(envKeyBits, new(big.Int).SetBytes(nonceB))
	pt, ok := HskeNlAeadDecrypt(key, nonce, nil, ct, tag)
	if !ok {
		return "", fmt.Errorf("wrong passphrase or corrupted/tampered file")
	}
	return string(pt), nil
}

func readPEMInts(path string) (string, [][]byte, error) {
	data, err := readFile(path)
	if err != nil {
		return "", nil, err
	}
	return parsePEMInts(path, data)
}

// parsePEMInts is readPEMInts on bytes already read (TODO #461: the nonce
// reader parses the bytes it judged instead of reopening the name).
func parsePEMInts(path string, data []byte) (string, [][]byte, error) {
	label, der, err := PemUnwrap(string(data))
	if err != nil {
		return "", nil, err
	}
	// FAIL CLOSED (TODO #268).  An envelope IS a valid DER SEQUENCE, so it
	// would parse cleanly and its salt/iterations/nonce be read as key
	// material.  The caller's "unrecognised PEM label" would refuse it, but
	// sends the reader looking for the wrong problem; naming it is the point.
	if label == lblEncPriv {
		return "", nil, fmt.Errorf("%s is a passphrase-encrypted private key; decrypt it "+
			"first with `pkey --decrypt --passphrase ... --in %s --out plain.pem`", path, path)
	}
	ints, enc, err := derParseLabeled(label, der)
	if err == nil {
		err = checkDerItems(label, ints)
	}
	if err == nil {
		err = checkDerCaps(label, ints, enc)
	}
	return label, ints, err
}

// rawEnd refuses bytes after a raw-body PEM's last field (TODO #372); the text
// is the one every CLI prints.
func rawEnd(label string, body []byte, off int) error {
	if off < len(body) {
		return fmt.Errorf("malformed PEM '%s': %d bytes after its last field", label, len(body)-off)
	}
	return nil
}

// rawLen refuses a per-round length byte other than the size n fixes: a
// shorter field was read past (TODO #407), a longer one carried bytes nothing
// reads, a second encoding (TODO #408).  Checked at the length byte, before
// the truncation checks; same text in all four CLIs.
func rawLen(label string, round int, field string, got, n, need int) error {
	return fmt.Errorf("malformed PEM '%s': round %d %s is %d bytes, n=%d needs %d",
		label, round, field, got, n, need)
}

// rawBits (TODO #408): an nb-byte big-endian field of an n-bit value has no
// bit above n; the writers mask every one and nothing reads the extra bits,
// so a set one is a second encoding.  round < 0 for a key field.
func rawBits(label string, round int, field string, v []byte, n int) error {
	spare := (n+7)/8*8 - n
	if spare == 0 || v[0]>>(8-spare) == 0 {
		return nil
	}
	if round < 0 {
		return fmt.Errorf("malformed PEM '%s': %s has bits above n=%d", label, field, n)
	}
	return fmt.Errorf("malformed PEM '%s': round %d %s has bits above n=%d", label, round, field, n)
}

// hcredVals (TODO #408): every HCRED coefficient is written reduced, Z_q (3
// bytes) below q = 65537 and Z_p (2 bytes) below p = 4096.  Checks cnt values
// of width w from off; returns the offset after them.
func hcredVals(label string, b []byte, off, cnt, w int) (int, error) {
	lim := 65537
	if w == 2 {
		lim = 4096
	}
	for i := 0; i < cnt; i++ {
		if off+w > len(b) {
			return off, nil // the reader's own truncation check
		}
		v := int(b[off])<<8 | int(b[off+1])
		if w == 3 {
			v = v<<8 | int(b[off+2])
		}
		if v >= lim {
			return off, fmt.Errorf("malformed PEM '%s': value %d at byte %d is not below %d", label, v, off, lim)
		}
		off += w
	}
	return off, nil
}

// hcredProofVals walks an accepted HCRED proof body in wire order: every
// Z_q value below q, each has_aux 0 or 1 (TODO #408).
func hcredProofVals(b []byte, n, rounds int) error {
	nb, nd, rows := hcredNbNd(n)
	off := 12
	var err error
	for r := 0; r < rounds; r++ {
		off += 96
		for j := 0; j < 3; j++ {
			for _, c := range []int{n, nb, nd, 1, rows, rows, n} {
				if off, err = hcredVals(lblHcredProof, b, off, c, 3); err != nil {
					return err
				}
			}
		}
		off += 64
		if off, err = hcredVals(lblHcredProof, b, off, 2*n+nb+nd, 3); err != nil {
			return err
		}
		if off >= len(b) {
			return nil
		}
		if b[off] > 1 {
			return fmt.Errorf("malformed PEM '%s': round %d has_aux is %d, expected 0 or 1", lblHcredProof, r, b[off])
		}
		off++
		if b[off-1] == 1 {
			if off, err = hcredVals(lblHcredProof, b, off, n+nb+nd, 3); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkDerCaps holds each field to the generated PEM_DER_FIELD_CAPS width
// (TODO #372): no field wider than its writer pads it to.
// checkDerCaps runs the generated field check: #372's widths, #373's
// encodings and value rules.
func checkDerCaps(label string, ints [][]byte, enc DerEnc) error {
	if len(enc.Width) != len(ints) {
		return fmt.Errorf("malformed PEM '%s': cannot parse DER", label)
	}
	if msg := derFieldCheck(label, ints, enc.Width, enc.Lead); msg != "" {
		return errors.New(msg)
	}
	return nil
}

func hkxMin(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// derParseLabeled is DerParseSeq behind DerSeqCheck (TODO #405), whose
// refusal names the PEM label in the text every CLI prints; DerSeqScan then
// gives each item's encoding (TODO #373) for the field checks.
func derParseLabeled(label string, der []byte) ([][]byte, DerEnc, error) {
	if msg := DerSeqCheck(label, der); msg != "" {
		return nil, DerEnc{}, errors.New(msg)
	}
	enc, kind, _ := DerSeqScan(der)
	if kind != 0 {
		return nil, enc, fmt.Errorf("malformed PEM '%s': cannot parse DER", label)
	}
	ints, err := DerParseSeq(der)
	return ints, enc, err
}

// checkDerItems holds a parsed DER SEQUENCE to the generated derItems table
// (TODO #367), so no decoder indexes past the end of a short list.
func checkDerItems(label string, ints [][]byte) error {
	lim, ok := derItems[label]
	if !ok || (len(ints) >= lim[0] && len(ints) <= lim[1]) {
		return nil
	}
	want := fmt.Sprint(lim[0])
	if lim[0] != lim[1] {
		want = fmt.Sprintf("%d..%d", lim[0], lim[1])
	}
	return fmt.Errorf("malformed PEM '%s': %d DER items, expected %s", label, len(ints), want)
}

// ── DER encoding helpers ─────────────────────────────────────────────────────

func derIntBig(v *big.Int, width int) ([]byte, error) {
	// FillBytes panics on a value wider than the field; a key read from a
	// crafted PEM reaches here with one (TODO #367).
	if (v.BitLen()+7)/8 > width {
		return nil, fmt.Errorf("value is %d bytes, wider than its %d-byte field",
			(v.BitLen()+7)/8, width)
	}
	return DerIntEnc(v.FillBytes(make([]byte, width)))
}

func derIntSmall(n int) ([]byte, error) {
	b := new(big.Int).SetInt64(int64(n)).Bytes()
	if len(b) == 0 {
		b = []byte{0}
	}
	return DerIntEnc(b)
}

// fillBA writes ba's octets RIGHT-ALIGNED into dst, which is what the
// *big.Int FillBytes calls this file used to make did.  A plain
// copy(dst, ba.Bytes()) is left-aligned and is NOT the same when the two
// lengths differ, so the alignment is spelled out rather than assumed equal
// (TODO #314 pass 3).
func fillBA(dst []byte, ba *BitArray) {
	b := ba.Bytes()
	copy(dst[len(dst)-len(b):], b)
}

func bytesToInt(b []byte) int {
	return int(new(big.Int).SetBytes(b).Int64())
}

// ── Polynomial pack/unpack (matches Python codec.pack_poly) ──────────────────

func packPoly(coeffs []int, bpc int) []byte {
	raw := make([]byte, len(coeffs)*bpc)
	for i, c := range coeffs {
		v := uint64(c)
		for j := bpc - 1; j >= 0; j-- {
			raw[i*bpc+j] = byte(v)
			v >>= 8
		}
	}
	return raw
}

func unpackPolyRaw(raw []byte, n, bpc int) []int {
	need := n * bpc
	if len(raw) < need {
		padded := make([]byte, need)
		copy(padded[need-len(raw):], raw)
		raw = padded
	}
	coeffs := make([]int, n)
	for i := range coeffs {
		v := 0
		for j := 0; j < bpc; j++ {
			v = (v << 8) | int(raw[i*bpc+j])
		}
		coeffs[i] = v
	}
	return coeffs
}

// ── Key serialization ────────────────────────────────────────────────────────

func encodeClassicalPriv(priv, pub *big.Int, nbits int, algo string) (string, error) {
	a, err := derIntBig(priv, nbits/8)
	if err != nil {
		return "", err
	}
	b, err := derIntBig(pub, nbits/8)
	if err != nil {
		return "", err
	}
	nn, err := derIntSmall(nbits)
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(a, b, nn)
	if err != nil {
		return "", err
	}
	return PemWrap(algoToPrivLbl[algo], seq), nil
}

func encodeClassicalPub(pub *big.Int, nbits int, algo string) (string, error) {
	b, err := derIntBig(pub, nbits/8)
	if err != nil {
		return "", err
	}
	nn, err := derIntSmall(nbits)
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(b, nn)
	if err != nil {
		return "", err
	}
	return PemWrap(algoToPubLbl[algo], seq), nil
}

func encodeRNLPriv(s, mBlind []int, n int, nA []byte) (string, error) {
	sDer, err := DerIntEnc(packPoly(s, 4))
	if err != nil {
		return "", err
	}
	mDer, err := DerIntEnc(packPoly(mBlind, 4))
	if err != nil {
		return "", err
	}
	nn, err := derIntSmall(n)
	if err != nil {
		return "", err
	}
	if nA == nil {
		seq, err := DerSeqEnc(sDer, mDer, nn)
		if err != nil {
			return "", err
		}
		return PemWrap(lblHkexRNLPriv, seq), nil
	}
	naDer, err := DerIntEnc(nA)
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(sDer, mDer, nn, naDer)
	if err != nil {
		return "", err
	}
	return PemWrap(lblHkexRNLPriv, seq), nil
}

func encodeRNLPub(C, mBlind []int, n int, nA []byte) (string, error) {
	cDer, err := DerIntEnc(packPoly(C, 2))
	if err != nil {
		return "", err
	}
	mDer, err := DerIntEnc(packPoly(mBlind, 4))
	if err != nil {
		return "", err
	}
	nn, err := derIntSmall(n)
	if err != nil {
		return "", err
	}
	if nA == nil {
		seq, err := DerSeqEnc(cDer, mDer, nn)
		if err != nil {
			return "", err
		}
		return PemWrap(lblHkexRNLPub, seq), nil
	}
	naDer, err := DerIntEnc(nA)
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(cDer, mDer, nn, naDer)
	if err != nil {
		return "", err
	}
	return PemWrap(lblHkexRNLPub, seq), nil
}

func encodeSternPriv(e, seed *BitArray, n int, algo string) (string, error) {
	a, err := derIntBig(e.BigInt(), n/8)
	if err != nil {
		return "", err
	}
	b, err := derIntBig(seed.BigInt(), n/8)
	if err != nil {
		return "", err
	}
	nn, err := derIntSmall(n)
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(a, b, nn)
	if err != nil {
		return "", err
	}
	return PemWrap(algoToPrivLbl[algo], seq), nil
}

// encodeSternLKey writes a long-form key: (e or syndrome, seed, n), each n/8 bytes.
func encodeSternLKey(first, seed []byte, n int, label string) (string, error) {
	a, err := derIntBig(new(big.Int).SetBytes(first), n/8)
	if err != nil {
		return "", err
	}
	b, err := derIntBig(new(big.Int).SetBytes(seed), n/8)
	if err != nil {
		return "", err
	}
	nn, err := derIntSmall(n)
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(a, b, nn)
	if err != nil {
		return "", err
	}
	return PemWrap(label, seq), nil
}

func encodeSternPub(syn *big.Int, seed *BitArray, n int, algo string) (string, error) {
	a, err := derIntBig(syn, n/8)
	if err != nil {
		return "", err
	}
	b, err := derIntBig(seed.BigInt(), n/8)
	if err != nil {
		return "", err
	}
	nn, err := derIntSmall(n)
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(a, b, nn)
	if err != nil {
		return "", err
	}
	return PemWrap(algoToPubLbl[algo], seq), nil
}

func encodeSessionKey(key *BitArray, nbits int) (string, error) {
	// Minimum byte width matching Python: max(1, (bit_length+7)//8)
	nb := (key.BigInt().BitLen() + 7) / 8
	if nb < 1 {
		nb = 1
	}
	a, err := derIntBig(key.BigInt(), nb)
	if err != nil {
		return "", err
	}
	nn, err := derIntSmall(nbits)
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(a, nn)
	if err != nil {
		return "", err
	}
	return PemWrap(lblSession, seq), nil
}

// encodeRNLResponse encodes Bob's HKEX-RNL step-1 response.
// hint is Go's native packed hint (2-bit per coeff).
// Bytes are reversed before DER encoding to match Python's big-endian convention.
// nB is Bob's 32-byte contributory nonce; pass nil to omit (old format).
func encodeRNLResponse(K_B *BitArray, C_B []int, hint []byte, n int, nB []byte) (string, error) {
	// K_B: minimum-width big-endian encoding
	nb := (K_B.BigInt().BitLen() + 7) / 8
	if nb < 1 {
		nb = 1
	}
	kDer, err := derIntBig(K_B.BigInt(), nb)
	if err != nil {
		return "", err
	}

	cDer, err := DerIntEnc(packPoly(C_B, 2))
	if err != nil {
		return "", err
	}

	// Reverse hint bytes: Go LSB-first → Python/DER big-endian
	hintRev := make([]byte, len(hint))
	for i, j := 0, len(hint)-1; i <= j; i, j = i+1, j-1 {
		hintRev[i], hintRev[j] = hint[j], hint[i]
	}
	hDer, err := DerIntEnc(hintRev)
	if err != nil {
		return "", err
	}

	// n and hint_len: n/2, the coefficients the hint covers, as the other three
	// CLIs and encodeHybridResponse write (this wrote n until TODO #373).
	nDer, err := derIntSmall(n)
	if err != nil {
		return "", err
	}
	hlDer, err := derIntSmall(n / 2)
	if err != nil {
		return "", err
	}

	if nB == nil {
		seq, err := DerSeqEnc(kDer, cDer, hDer, nDer, hlDer)
		if err != nil {
			return "", err
		}
		return PemWrap(lblRnlResp, seq), nil
	}
	nbDer, err := DerIntEnc(nB)
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(kDer, cDer, hDer, nDer, hlDer, nbDer)
	if err != nil {
		return "", err
	}
	return PemWrap(lblRnlResp, seq), nil
}

// padLeftN pads src with leading zero bytes to exactly n bytes.
func padLeftN(src []byte, n int) []byte {
	if len(src) >= n {
		return src[len(src)-n:]
	}
	out := make([]byte, n)
	copy(out[n-len(src):], src)
	return out
}

// rnlContributoryKDF derives the final HKEX-RNL session key.
// Returns HFSCX-256(kRaw || nA || nB); nA and nB must each be 32 bytes.
// Pass make([]byte, 32) for zero nonces when interoperating with old peers.
// isSet reports whether the named flag was explicitly given on the command line
// (flag.FlagSet.Visit walks only the flags that were actually set).
// TODO #381: the shape of the argument list, in one rule shared by all four CLIs.
//
//   - `--flag=value` is `--flag value`.  A boolean flag takes no value, so
//     `--aead=false` is refused instead of quietly switching AEAD off.
//   - A value-taking flag needs a value: at the end of the list, or followed by
//     another flag of this subcommand, it is refused.  The flag package would
//     take `--out --algo` as the file name "--algo".
//   - A token that is neither a flag nor a flag's value is refused.  The flag
//     package stops at the first one and the commands never looked at the
//     rest, so `genpkey --algo hpks extra` ran and `genpkey extra --algo hpks`
//     ran WITHOUT its --algo.
//   - Where Python requires --in or --out, so does this CLI (requiredFlags).
//     They used to default to "-", so an omitted --in read stdin and an omitted
//     --out wrote stdout; "-" still means exactly that when given.
//
// The threshold path lists (--commits / --commit / --partials / --partial) are
// removed by filterMultiFlags before this runs (TODO #270).
var requiredFlags = map[string][]string{
	"kex": {"out"}, "dgst": {"in"}, "enc": {"in", "out"}, "dec": {"in", "out"},
	"sign": {"in", "out"}, "verify": {"in"}, "encfile": {"in", "out"},
	"decfile": {"in", "out"}, "twk": {"in"},
	"threshold-aggregate": {"in", "out"}, "threshold-respond": {"out"},
	"threshold-combine": {"out"},
}

func flagOf(fs *flag.FlagSet, tok string) (*flag.Flag, string, bool) {
	if len(tok) < 2 || tok[0] != '-' || tok == "--" {
		return nil, "", false
	}
	name := strings.TrimPrefix(strings.TrimPrefix(tok, "-"), "-")
	hasEq := false
	if k := strings.IndexByte(name, '='); k >= 0 {
		name, hasEq = name[:k], true
	}
	return fs.Lookup(name), name, hasEq
}

func isBoolFlag(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

func parseArgs(fs *flag.FlagSet, args []string) {
	cmd := fs.Name()
	args = markSecretPrompts(fs, args) // TODO #467/#469
	for i := 0; i < len(args); i++ {
		f, name, hasEq := flagOf(fs, args[i])
		if f == nil {
			continue // a value, a stray token, or an unknown flag fs.Parse reports
		}
		if isBoolFlag(f) {
			if hasEq {
				fmt.Fprintf(os.Stderr, "%s: --%s takes no value\n", cmd, name)
				hkxExit(2)
			}
			continue
		}
		if hasEq {
			continue
		}
		if i+1 >= len(args) {
			fmt.Fprintf(os.Stderr, "%s: --%s needs a value\n", cmd, name)
			hkxExit(2)
		}
		if g, _, _ := flagOf(fs, args[i+1]); g != nil {
			fmt.Fprintf(os.Stderr, "%s: --%s needs a value\n", cmd, name)
			hkxExit(2)
		}
		i++ // its value
	}
	// TODO #471: ContinueOnError, so a refusal in a shell action ends that
	// action, not the shell; the statuses are ExitOnError's (-h 0, else 2).
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			hkxExit(0)
		}
		hkxExit(2)
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "%s: unexpected argument '%s'\n", cmd, fs.Arg(0))
		hkxExit(2)
	}
	for _, r := range requiredFlags[cmd] {
		if !isSet(fs, r) {
			fmt.Fprintf(os.Stderr, "%s: --%s required\n", cmd, r)
			hkxExit(1)
		}
	}
}

// markSecretPrompts gives a secret flag (--passphrase, --password) given
// WITHOUT a value -- at the end of args, or followed by a flag this subcommand
// knows, the test below that refuses a missing value -- the promptSentinel as
// its value, so resolveSecret prompts for it instead (TODO #467/#469).
func markSecretPrompts(fs *flag.FlagSet, args []string) []string {
	var out []string
	for i, a := range args {
		f, name, hasEq := flagOf(fs, a)
		bare := f != nil && !hasEq && secretFlags[name]
		if bare && i+1 < len(args) {
			if g, _, _ := flagOf(fs, args[i+1]); g == nil {
				bare = false
			}
		}
		if bare && out == nil {
			out = append([]string(nil), args[:i]...)
		}
		if bare {
			out = append(out, "--"+name+"="+promptSentinel)
		} else if out != nil {
			out = append(out, a)
		}
	}
	if out == nil {
		return args
	}
	return out
}

// secretFileMax is the longest secret --passphrase-file / --password-file may
// hold (TODO #396).
const secretFileMax = 1024

// resolveSecret reads --NAME-file, when given, into the --NAME flag itself
// (TODO #396), so every check the inline flag already has (#376) applies to
// the file's secret unchanged.  The file form keeps the secret off the command
// line, where any local user can read it.  The secret is the file's bytes with
// at most one trailing line ending removed; it must be one line of valid UTF-8
// with no NUL and at most secretFileMax bytes, so all four CLIs hash the same
// bytes.  stdinTaken refuses `-` when another input already reads stdin.
// setting: the caller SETS this secret (pkey --encrypt, TODO #487), so a
// prompt asks twice even where confirmSecret does not say so.
func resolveSecret(fs *flag.FlagSet, cmd, name string, path *string, stdinTaken bool, setting ...bool) {
	fileFlag := name + "-file"
	fail := func(msg string) {
		fmt.Fprintf(os.Stderr, "%s: %s\n", cmd, msg)
		hkxExit(1)
	}
	// TODO #467/#469: --NAME without a value prompts for it, twice when the
	// secret is being set.
	if isSet(fs, name) && fs.Lookup(name).Value.String() == promptSentinel {
		if isSet(fs, fileFlag) {
			fail(fmt.Sprintf("give only one of --%s or --%s", name, fileFlag))
		}
		confirm := confirmSecret[cmd] || (len(setting) > 0 && setting[0])
		_ = fs.Set(name, promptSecret(cmd, name, confirm))
		return
	}
	if !isSet(fs, fileFlag) {
		return
	}
	if isSet(fs, name) {
		fail(fmt.Sprintf("give only one of --%s or --%s", name, fileFlag))
	}
	if *path == "-" && stdinTaken {
		fail(fmt.Sprintf("--%s -: another input already reads stdin", fileFlag))
	}
	var src io.Reader
	if *path == "-" {
		src = os.Stdin
	} else {
		f, err := os.Open(*path)
		if err != nil {
			fail(fmt.Sprintf("cannot read --%s %s", fileFlag, *path))
		}
		defer f.Close()
		src = f
	}
	raw, err := io.ReadAll(io.LimitReader(src, secretFileMax+3))
	if err != nil {
		fail(fmt.Sprintf("cannot read --%s %s", fileFlag, *path))
	}
	if n := len(raw); n >= 2 && raw[n-2] == '\r' && raw[n-1] == '\n' {
		raw = raw[:n-2]
	} else if n >= 1 && raw[n-1] == '\n' {
		raw = raw[:n-1]
	}
	switch {
	case len(raw) > secretFileMax:
		fail(fmt.Sprintf("--%s holds more than %d bytes", fileFlag, secretFileMax))
	case strings.IndexByte(string(raw), 0) >= 0:
		fail(fmt.Sprintf("--%s holds a NUL byte", fileFlag))
	case strings.ContainsAny(string(raw), "\r\n"):
		fail(fmt.Sprintf("--%s must hold one line", fileFlag))
	case !utf8.Valid(raw):
		fail(fmt.Sprintf("--%s is not valid UTF-8", fileFlag))
	}
	_ = fs.Set(name, string(raw))
}

func isSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// rnlKeyBits returns the RAW reconciliation width for an HKEX-RNL ring of
// dimension n (TODO #223).  Reconciliation extracts 2 bits from each of
// keyBits/2 coefficients, so a ring of n coefficients supplies at most 2n key
// bits.  Since TODO #223 the ring dimension (RnlN = 1024) and the key width
// (256) are separate; a small demo/test ring can only supply n raw bits.
//
// This is the width of K_raw — the contributory KDF's input — not the width of
// the session key that comes out of it.  See rnlSessionBits (TODO #228).
func rnlKeyBits(n int) int {
	if n >= 256 {
		return 256
	}
	return n
}

// rnlSessionBits returns the DERIVED session-key width for HKEX-RNL, which is
// always 256 regardless of ring dimension (TODO #228): rnlContributoryKDF
// returns an HFSCX-256 digest, and the ring only bounds how much raw entropy
// feeds into it.  Labelling the session key with rnlKeyBits(n) made Go truncate
// that digest to n bits below n=256 while Python kept all 256, so the two CLIs
// derived different keys from the same handshake.  At n >= 256 the two
// functions coincide, so the deployed n=1024 wire format is unchanged.
//
// n is accepted and ignored so call sites read symmetrically with rnlKeyBits.
// HKEX-GF is genuinely nbits-wide and must not use this.
func rnlSessionBits(n int) int {
	_ = n
	return 256
}

// rnlContributoryKDF derives the HKEX-RNL session key: HFSCX-256(K_raw || nA ||
// nB).  rawBits is the width K_raw is serialised at (rnlKeyBits); the result is
// always rnlSessionBits wide, since it is a whole HFSCX-256 digest.
//
// TODO #261 (v6.1.0): the body moved to the suite as RnlContributoryKdf, where
// C and Java had always kept theirs.  This wrapper stays only to keep the call
// sites reading in rnlKeyBits/rnlSessionBits terms; it must not grow a body
// again.  The width assertion below is what makes the delegation safe: the
// suite returns a whole 256-bit digest, which is rnlSessionBits by definition.
func rnlContributoryKDF(kRaw *BitArray, rawBits int, nA, nB []byte) *BitArray {
	k := RnlContributoryKdf(kRaw, rawBits, nA, nB)
	if k.Size() != rnlSessionBits(rawBits) {
		panic("rnlContributoryKDF: suite KDF width != rnlSessionBits")
	}
	return k
}

// ── TODO #167: hybrid HKEX-RNL + HPKE-Stern-KEM combiner (port of TODO #162) ─

// rnlHintToBytes unpacks Go's native 2-bit-per-coefficient hint packing
// (RnlHint/RnlAgree's []byte return) into one raw byte per coefficient
// (value 0..3), matching Python's `hint` list representation used as the
// combiner's `hint_used` transcript input (n/2 coefficients).
func rnlHintToBytes(hint []byte, n int) []byte {
	half := n / 2
	out := make([]byte, half)
	for i := 0; i < half; i++ {
		out[i] = (hint[i/4] >> uint((i%4)*2)) & 3
	}
	return out
}

// hybridRnlSternCombine implements the SP 800-227 §4.6-style IND-CCA-preserving
// key combiner from TODO #162/§11.16, ported bit-for-bit from Python's
// _hybrid_rnl_stern_combine:
//
//	K = HFSCX-256-DS(0x05, K1 || K2 || C_A || m_A || C_B || hint || h_pub || syn ||
//	                  c1 || "HERRADURA-HYBRID-RNL-STERN-v2")
//
// c1 and v2 since TODO #447: the KEM ciphertext is (syn, c1) now.
func hybridRnlSternCombine(K1 *big.Int, K2 []byte, C_A, m_A, C_B []int, hintUsed []byte,
	hPub, syn *big.Int, c1 []byte, n, rQC int) *big.Int {
	// K1 is serialised at the KEY width, not the ring dimension. Those were the
	// same number until TODO #223 moved the ring to 1024 while the derived key
	// stayed 256 bits; using n here writes 128 zero-padded bytes where C's
	// combiner writes KEYBYTES (32), so the two sides derive different keys.
	K1Bytes := padLeftN(K1.Bytes(), rnlSessionBits(n)/8)
	C_A_packed := packPoly(C_A, 2)
	m_A_packed := packPoly(m_A, 4)
	C_B_packed := packPoly(C_B, 2)
	rb := (rQC + 7) / 8
	hPubBytes := padLeftN(hPub.Bytes(), rb)
	synBytes := padLeftN(syn.Bytes(), rb)

	data := make([]byte, 0, len(K1Bytes)+len(K2)+len(C_A_packed)+len(m_A_packed)+
		len(C_B_packed)+len(hintUsed)+len(hPubBytes)+len(synBytes)+len(c1)+32)
	data = append(data, K1Bytes...)
	data = append(data, K2...)
	data = append(data, C_A_packed...)
	data = append(data, m_A_packed...)
	data = append(data, C_B_packed...)
	data = append(data, hintUsed...)
	data = append(data, hPubBytes...)
	data = append(data, synBytes...)
	data = append(data, c1...)
	data = append(data, []byte("HERRADURA-HYBRID-RNL-STERN-v2")...)

	digest := Hfscx256DS(0x05, data, nil)
	return new(big.Int).SetBytes(digest)
}

// rnlSp800227KDF is HKEX-RNL's opt-in context-bound KDF (`kex --kdf sp800227`,
// TODO #165; ported from Python's _hkex_rnl_sp800227_kdf by TODO #442):
//
//	K' = HFSCX-256-DS(0x06, K || C_A || m_A || C_B || hint_used ||
//	                  "HERRADURA-HKEX-RNL-SP800227-v1")
//
// K is serialised at the session-key width, as hybridRnlSternCombine's K1 is.
func rnlSp800227KDF(K *BitArray, C_A, m_A, C_B []int, hintUsed []byte, n int) *BitArray {
	data := make([]byte, 0, 32+8*n+len(hintUsed)+32)
	data = append(data, padLeftN(K.BigInt().Bytes(), rnlSessionBits(n)/8)...)
	data = append(data, packPoly(C_A, 2)...)
	data = append(data, packPoly(m_A, 4)...)
	data = append(data, packPoly(C_B, 2)...)
	data = append(data, hintUsed...)
	data = append(data, []byte("HERRADURA-HKEX-RNL-SP800227-v1")...)
	return NewBitArray(256, new(big.Int).SetBytes(Hfscx256DS(0x06, data, nil)))
}

// encodeHybridResponse encodes Bob's hybrid-rnl-stern response:
// (K, C_B, hint, n, hint_len, n_B, syn, c1, r) — matching Python's
// _encode_hybrid_response field order exactly (c1 since TODO #447).
func encodeHybridResponse(K *big.Int, C_B []int, hintUsedLen int, hint []byte, n int,
	nB []byte, syn *big.Int, c1 []byte, rQC int) (string, error) {
	Knb := (K.BitLen() + 7) / 8
	if Knb < 1 {
		Knb = 1
	}
	kDer, err := derIntBig(K, Knb)
	if err != nil {
		return "", err
	}
	cDer, err := DerIntEnc(packPoly(C_B, 2))
	if err != nil {
		return "", err
	}

	// Reverse hint bytes: Go LSB-first → Python/DER big-endian (matches
	// encodeRNLResponse's convention).
	hintRev := make([]byte, len(hint))
	for i, j := 0, len(hint)-1; i <= j; i, j = i+1, j-1 {
		hintRev[i], hintRev[j] = hint[j], hint[i]
	}
	hDer, err := DerIntEnc(hintRev)
	if err != nil {
		return "", err
	}
	nDer, err := derIntSmall(n)
	if err != nil {
		return "", err
	}
	hlDer, err := derIntSmall(hintUsedLen)
	if err != nil {
		return "", err
	}
	nbDer, err := DerIntEnc(nB)
	if err != nil {
		return "", err
	}
	rb := (rQC + 7) / 8
	synDer, err := derIntBig(syn, rb)
	if err != nil {
		return "", err
	}
	c1Der, err := DerIntEnc(c1)
	if err != nil {
		return "", err
	}
	rDer, err := derIntSmall(rQC)
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(kDer, cDer, hDer, nDer, hlDer, nbDer, synDer, c1Der, rDer)
	if err != nil {
		return "", err
	}
	return PemWrap(lblHybridResp, seq), nil
}

// decodeHybridResponse returns (K, C_B, hintPacked (Go's native 2-bit-per-
// coefficient packing, suitable as RnlAgree's hintIn), n, nB, syn, c1, rQC) from
// a HYBRID-RNL-STERN RESPONSE PEM's parsed DER ints. Use rnlHintToBytes on
// the returned hintPacked to get the combiner's raw per-coefficient bytes.
func decodeHybridResponse(ints [][]byte) (K *big.Int, C_B []int, hintPacked []byte,
	n int, nB []byte, syn *big.Int, c1 []byte, rQC int) {
	K = new(big.Int).SetBytes(ints[0])
	n = rnlWireN(ints[3], "kex hybrid-rnl-stern")

	C_B = unpackPolyRaw(ints[1], n, 2)

	// Undo the encode-time byte reversal to recover Go's native packed hint.
	hintN := n / 8
	hintRaw := ints[2]
	hintBuf := make([]byte, hintN)
	if len(hintRaw) > hintN {
		hintRaw = hintRaw[len(hintRaw)-hintN:]
	}
	copy(hintBuf[hintN-len(hintRaw):], hintRaw)
	for i, j := 0, hintN-1; i < j; i, j = i+1, j-1 {
		hintBuf[i], hintBuf[j] = hintBuf[j], hintBuf[i]
	}

	nB = padLeftN(ints[5], 32)
	rQC = bounded(wireInt(ints[8], "QC-MDPC r", "kex hybrid-rnl-stern"), QcMdpcR, QcMdpcR,
		"QC-MDPC r", "kex hybrid-rnl-stern")
	rb := (rQC + 7) / 8
	syn = new(big.Int).SetBytes(padLeftN(ints[6], rb))
	c1 = padLeftN(ints[7], QcMdpcMBytes)
	return K, C_B, hintBuf, n, nB, syn, c1, rQC
}

// ── HPKS-WOTS-F one-time signature helpers (TODO #120) ───────────────────────
//
// One-time use is enforced via a `<key>.idx` state file (0 = unused, 1 = burned).
// A WOTS public key / signature is WotsL chain values, serialised as a single
// (WotsL * 32)-byte DER INTEGER blob.

func wotsIdxPath(keyPath string) string { return keyPath + ".idx" }

// otsRequireKeyFile: TODO #420.  A one-time-signature key must be a regular
// file, because its state lives beside it in <key>.idx.  From stdin (`-`), a
// pipe or a device there is no such place: C and Go used to keep it in
// ./-.idx, shared by every key piped in from that directory, and Java kept
// none at all.
func otsRequireKeyFile(cmd, path, flagName string) {
	bad := path == "" || path == "-"
	if !bad {
		if st, err := os.Stat(path); err == nil && !st.Mode().IsRegular() {
			bad = true
		}
	}
	if bad {
		fmt.Fprintf(os.Stderr, "%s: a one-time-signature key must be a regular file given by %s "+
			"(its state lives in <key>.idx); it cannot be read from or written to "+
			"stdin, a pipe or a device\n", cmd, flagName)
		hkxExit(1)
	}
}

// otsOpenWait bounds the open of a state sidecar (TODO #427).  The CLI is one
// file built for every GOOS, and syscall.O_NONBLOCK does not exist on js/wasm
// or wasip1, so the open cannot be made non-blocking portably.  Instead it runs
// under a deadline: opening a regular file returns at once, and an open still
// pending when the deadline passes is a FIFO with no writer (or a stalled
// filesystem), which is refused -- fail closed, never a hang.
const otsOpenWait = 3 * time.Second

// otsStateOpenRead opens a state sidecar FIRST and then judges what it opened,
// as the C and Python readers do (TODO #426, #427): there is no check of the
// name before the open, so no window in which a FIFO swapped in can make the
// open block.  The opened file must be regular, and the same non-link entry
// Lstat names (os.SameFile), as writeOutFile checks (TODO #417).
func otsStateOpenRead(p string) ([]byte, string) { return openReadRegular(p, 64) }

// openReadRegular is otsStateOpenRead's body with a read limit, shared with the
// threshold nonce reader (TODO #461).
func openReadRegular(p string, limit int64) ([]byte, string) {
	type opened struct {
		f   *os.File
		err error
	}
	ch := make(chan opened, 1)
	go func() { f, err := openInFile(p); ch <- opened{f, err} }() // TODO #486
	var f *os.File
	select {
	case o := <-ch:
		if o.err != nil {
			if o.err == errReparsePoint {
				return nil, "not a regular file"
			}
			if _, lerr := os.Lstat(p); lerr != nil {
				return nil, "missing"
			}
			return nil, "not a regular file"
		}
		f = o.f
	case <-time.After(otsOpenWait):
		// The goroutine stays blocked; the caller exits on the refusal.
		return nil, "not a regular file"
	}
	defer f.Close()
	st, err1 := f.Stat()
	named, err2 := os.Lstat(p)
	if err1 != nil || err2 != nil || !st.Mode().IsRegular() ||
		named.Mode()&os.ModeSymlink != 0 || !os.SameFile(st, named) {
		return nil, "not a regular file"
	}
	b, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, "unreadable"
	}
	return b, ""
}

// otsStateRead is the ONE reader of a one-time-signature state sidecar, for
// WOTS (max 1) and XMSS (max 2^h).  TODO #419: it fails CLOSED -- the file must
// exist, be a regular file (not a link), and hold exactly one canonical decimal
// (`0`, or digits with no leading zero, at most 10, an optional single trailing
// newline) no larger than max.  Anything else used to read as 0 (unused), so an
// empty file left by a crash let a WOTS key sign again.
func otsStateRead(keyPath string, max uint64) uint64 {
	p := wotsIdxPath(keyPath)
	why := ""
	var v uint64
	// Judge what was OPENED, not the name (the race CodeQL reported in the C
	// CLI, TODO #426), and never block on the open (TODO #427).
	if b, rerr := otsStateOpenRead(p); rerr != "" {
		why = rerr
	} else {
		d := b
		if len(d) > 0 && d[len(d)-1] == '\n' {
			d = d[:len(d)-1]
		}
		ok := len(d) >= 1 && len(d) <= 10 && !(len(d) > 1 && d[0] == '0')
		for _, c := range d {
			if !ok {
				break
			}
			if c < '0' || c > '9' {
				ok = false
			} else {
				v = v*10 + uint64(c-'0')
			}
		}
		if !ok {
			why = "damaged (not one canonical decimal count)"
		} else if v > max {
			why = "damaged (count out of range)"
		}
	}
	if why != "" {
		fmt.Fprintf(os.Stderr, "sign: one-time-signature state file %s is %s; refusing to sign "+
			"(restore it, or generate a new key)\n", p, why)
		hkxExit(1)
	}
	return v
}

func wotsIsUsed(keyPath string) bool { return otsStateRead(keyPath, 1) != 0 }

// wotsWriteIdx writes a one-time-signature state sidecar or exits.  TODO
// #417: the error used to be discarded, and sign wrote the signature BEFORE
// burning the leaf, so an unwritable .idx released a signature and left its
// leaf unconsumed for the next sign.  Now the state is written and fsync'd
// first, and a failure stops the command before a signature exists.
func wotsWriteIdx(keyPath string, val int) {
	p := wotsIdxPath(keyPath)
	if err := writeOutFile(p, []byte(fmt.Sprintf("%d\n", val)), true); err != nil {
		fmt.Fprintf(os.Stderr, "cannot write one-time-signature state file %s: %v\n", p, err)
		hkxExit(1)
	}
}

func wotsBlobPack(vals [WotsL]*BitArray) []byte {
	blob := make([]byte, WotsL*32)
	for i := 0; i < WotsL; i++ {
		fillBA(blob[i*32 : (i+1)*32], vals[i])
	}
	return blob
}

func wotsBlobUnpack(v []byte) [WotsL]*BitArray {
	blob := make([]byte, WotsL*32)
	if len(v) > len(blob) {
		v = v[len(v)-len(blob):]
	}
	copy(blob[len(blob)-len(v):], v)
	var out [WotsL]*BitArray
	for i := 0; i < WotsL; i++ {
		out[i] = NewBitArray(256, new(big.Int).SetBytes(blob[i*32:(i+1)*32]))
	}
	return out
}

func encodeWotsBlobPEM(vals [WotsL]*BitArray, label string) string {
	blob := wotsBlobPack(vals)
	bd, _ := derIntBig(new(big.Int).SetBytes(blob), len(blob))
	ed, _ := derIntSmall(WotsL)
	seq, _ := DerSeqEnc(bd, ed)
	return PemWrap(label, seq)
}

// ── HPKS-XMSS-F helpers (TODO #208) ───────────────────────────────────────────
//
// Leaf-index one-time-use state is tracked in a `<key>.idx` sidecar file
// (0-based next-unused-leaf), reusing the same convention as HPKS-WOTS-F's
// 0/1 burned flag (wotsIdxPath above).

func xmssReadIdx(keyPath string, numLeaves int) int {
	return int(otsStateRead(keyPath, uint64(numLeaves))) // TODO #419
}

func xmssWriteIdx(keyPath string, val int) { wotsWriteIdx(keyPath, val) } // same sidecar, same rule (#417)

// alignBlob right-aligns v into a dst_len-byte slice (generic version of
// wotsBlobUnpack's alignment, for arbitrary blob sizes).
func alignBlob(v []byte, dstLen int) []byte {
	blob := make([]byte, dstLen)
	if len(v) > dstLen {
		v = v[len(v)-dstLen:]
	}
	copy(blob[dstLen-len(v):], v)
	return blob
}

// ── HPKS-Ring signature helpers (TODO #415) ──────────────────────────────────
//
// PEM "HERRADURA HPKS-RING-V2 SIGNATURE": SEQ(n, k, rounds, D, blob) -- D the
// 32-byte transcript digest, blob the rest of the package's signature (per
// round the unopened commitment and the opening), minimal DER; its exact length
// follows from the challenges D derives.  SPEC.md §11.2.

const ringV1Refused = "this is a version-1 HPKS-Ring signature (HERRADURA HPKS-RING " +
	"SIGNATURE), which is forgeable without any member's key (TODO #415) and is no " +
	"longer accepted; re-sign it with this release"

// loadRing reads --ring: every member's seed (n/8 bytes) and big-endian
// syndrome (n/16), and the members' one width.
func loadRing(ringArg string) ([]RingMember, int) {
	var paths []string
	for _, p := range strings.Split(ringArg, ",") {
		if p != "" {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "hpks-ring: --ring needs at least one member public key")
		hkxExit(1)
	}
	if len(paths) > ringMaxK {
		fmt.Fprintf(os.Stderr, "hpks-ring: --ring lists %d members, at most %d supported\n", len(paths), ringMaxK)
		hkxExit(1)
	}
	var ring []RingMember
	ringN := -1
	for _, p := range paths {
		label, ints, err := readPEMInts(p)
		if err != nil {
			die("hpks-ring", err)
		}
		if label != lblHpksSternPub {
			fmt.Fprintf(os.Stderr, "hpks-ring: ring member '%s' is %s, expected hpks-stern\n", p, label)
			hkxExit(1)
		}
		n := sternWireN(ints[2], "hpks-ring")
		if ringN < 0 {
			ringN = n
		} else if n != ringN {
			fmt.Fprintln(os.Stderr, "hpks-ring: all ring members must share the same n")
			hkxExit(1)
		}
		m := RingMember{
			Seed:     sternLField(ints[1], n, "seed", "hpks-ring"),
			Syndrome: sternLField(ints[0], n, "syndrome", "hpks-ring")[n/8-n/16:],
		}
		for _, o := range ring {
			if bytes.Equal(o.Seed, m.Seed) && bytes.Equal(o.Syndrome, m.Syndrome) {
				fmt.Fprintf(os.Stderr, "hpks-ring: --ring lists the member '%s' twice\n", p)
				hkxExit(1)
			}
		}
		ring = append(ring, m)
	}
	return ring, ringN
}

func encodeRingSig(sig []byte, n, k, rounds int) string {
	nd, _ := derIntSmall(n)
	kd, _ := derIntSmall(k)
	rdd, _ := derIntSmall(rounds)
	dd, _ := DerIntEnc(sig[:32])
	gd, _ := derIntSmall(int(new(big.Int).SetBytes(sig[32:36]).Int64())) // TODO #500: the grinding counter
	body := new(big.Int).SetBytes(sig[36:]).Bytes()
	if len(body) == 0 {
		body = []byte{0}
	}
	bd, _ := DerIntEnc(body)
	seq, _ := DerSeqEnc(nd, kd, rdd, dd, gd, bd)
	return PemWrap(lblRingSig, seq)
}

// decodeRingSig returns the signature bytes (D || grind || blob) and its n, k, rounds.
func decodeRingSig(path string) ([]byte, int, int, int) {
	if data, err := readFile(path); err == nil {
		if label, _, err := PemUnwrap(string(data)); err == nil && label == lblRingSigV1 {
			fmt.Fprintln(os.Stderr, "verify: "+ringV1Refused)
			hkxExit(1)
		}
	}
	label, ints, err := readPEMInts(path)
	if err != nil {
		die("verify", err)
	}
	if label != lblRingSig {
		fmt.Fprintf(os.Stderr, "verify: expected HPKS-RING-V2 SIGNATURE PEM, got %q\n", label)
		hkxExit(1)
	}
	if len(ints) == 5 {
		sternPreGrindRefuse("verify", "HPKS-Ring signature") // TODO #500
	}
	n := boundedSternN(wireInt(ints[0], "n", "verify"), "verify")
	k := bounded(wireInt(ints[1], "ring member count", "verify"), 1, ringMaxK, "ring member count", "verify")
	rounds := bounded(wireInt(ints[2], "round count", "verify"), 1, SdfMaxRounds, "round count", "verify")
	D := fitBytes(ints[3], 32, "digest", "verify")
	gb := fitBytes(ints[4], 4, "grinding counter", "verify")
	blen := HpksSternRingSigLen(D, uint32(new(big.Int).SetBytes(gb).Uint64()), k, n, rounds) - 36
	out := append(append(D, gb...), fitBytes(ints[5], blen, "signature body", "verify")...)
	return out, n, k, rounds
}

// ── genpkey ──────────────────────────────────────────────────────────────────

// genpkeyDefaultBits is genpkey's --bits default.  An algorithm with its own
// natural width (hpks-zkp-nl, TODO #281) tests isSet(fs, "bits") instead of
// comparing against this value, so an explicit --bits 256 is not "unset" (#374).
const genpkeyDefaultBits = 256

// paramSet is one row of genpkey's key parameter-set table (TODO #379); the
// rows are generated into paramSets by spec/generate_spec.py.
type paramSet struct {
	algo      string
	bits      int // -1: no --bits value names this row
	level     string
	isDefault bool
	status    string
	security  string
	ports     string // the CLIs that run this row today
	withdrawn string
}

func strIn(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// resolveKeyParams resolves genpkey's --bits / --level against paramSets.  It
// returns the row's bits (-1 for a row with no width), 0 when the algorithm has
// fixed parameters and neither flag was given, or -2 when --bits goes to the
// algorithm's own rule (hpks-zkp-nl).  Every refusal happens here, before any
// key is generated, with the message the other three CLIs print.
func resolveKeyParams(algo string, bitsSet bool, bitsS string, levelSet bool, levelS string) int {
	fail := func(f string, a ...interface{}) {
		fmt.Fprintf(os.Stderr, f+"\n", a...)
		hkxExit(1)
	}
	if strIn(paramFixed, algo) {
		if bitsSet || levelSet {
			fail("genpkey: --algo %s has fixed parameters; --bits and --level do not apply", algo)
		}
		return 0
	}
	if bitsSet && levelSet {
		fail("genpkey: give --bits or --level, not both")
	}
	var rows []paramSet
	for _, r := range paramSets {
		if r.algo == algo {
			rows = append(rows, r)
		}
	}
	if len(rows) == 0 {
		return 0
	}
	var row paramSet
	found := false
	switch {
	case levelSet:
		if !strIn(paramLevels, levelS) {
			fail("genpkey: --level must be one of %s, got '%s'", strings.Join(paramLevels, ", "), levelS)
		}
		for _, r := range rows {
			if r.level == levelS {
				row, found = r, true
			}
		}
		if !found {
			var avail []string
			for _, l := range paramLevels {
				for _, r := range rows {
					if r.level == l {
						avail = append(avail, l)
						break
					}
				}
			}
			msg := fmt.Sprintf("genpkey: --level %s is not available for --algo %s (available: %s)",
				levelS, algo, strings.Join(avail, ", "))
			if note, ok := paramLevelNotes[algo]; ok {
				msg += "; " + note
			}
			fail("%s", msg)
		}
	case bitsSet:
		if strIn(paramOwnBits, algo) {
			return -2
		}
		var listed []string
		firstLevel := ""
		for _, r := range rows {
			if r.bits > 0 && r.withdrawn == "" {
				listed = append(listed, strconv.Itoa(r.bits))
			}
			if firstLevel == "" && r.level != "" {
				firstLevel = r.level
			}
		}
		if len(listed) == 0 {
			fail("genpkey: --bits does not apply to --algo %s (use --level %s)", algo, firstLevel)
		}
		for _, r := range rows {
			if r.bits > 0 && strconv.Itoa(r.bits) == bitsS {
				row, found = r, true
			}
		}
		if !found {
			fail("genpkey: --bits must be one of %s for --algo %s, got '%s'",
				strings.Join(listed, ", "), algo, bitsS)
		}
		if row.withdrawn != "" {
			fail("genpkey: --bits %d for --algo %s is withdrawn: %s", row.bits, algo, row.withdrawn)
		}
	default:
		for _, r := range rows {
			if r.isDefault {
				row = r
			}
		}
	}
	if !strIn(strings.Fields(row.ports), "go") {
		var here []string
		for _, r := range rows {
			if r.bits > 0 && strIn(strings.Fields(r.ports), "go") {
				here = append(here, strconv.Itoa(r.bits))
			}
		}
		fail("genpkey: --algo %s at %d bits is not yet supported by this CLI (supported here: %s)",
			algo, row.bits, strings.Join(here, ", "))
	}
	dflt := 0
	for _, r := range rows {
		if r.isDefault {
			dflt = r.bits
		}
	}
	if row.bits > 0 && row.bits < dflt {
		fmt.Fprintf(os.Stderr, "WARNING: --algo %s at %d bits is a demonstration width (estimated security: %s)\n",
			algo, row.bits, row.security)
	}
	return row.bits
}

func cmdGenpkey(args []string) {
	fs := flag.NewFlagSet("genpkey", flag.ContinueOnError)
	algo := fs.String("algo", "", "Algorithm (hkex-gf|hkex-rnl|hpks|hpks-nl|hpke|hpke-nl|hpke-nl3|hpks-stern|hpke-stern|hcred|hpks-wots|hpks-xmss)")
	bitsS := fs.String("bits", "", "Key size in bits: key width, HKEX-RNL ring dimension or Stern-F N, from the algorithm's listed values (TODO #379); prefer --level")
	levelS := fs.String("level", "", "Parameter set by the strength it is sized for: demo, 128 (192, 256 reserved)")
	out  := fs.String("out", "-", "Output path (- = stdout)")
	xmssHeightS := fs.String("xmss-height", "10", "hpks-xmss: tree height (2^H leaves, 1 to 20)")
	passphrase := fs.String("passphrase", "", "Encrypt the exported private key under this passphrase (TODO #268)")
	passphraseFile := fs.String("passphrase-file", "", "Read the passphrase from FILE (- = stdin), off the command line (TODO #396)")
	kdfIterationsS := fs.String("kdf-iterations", strconv.Itoa(pbkdf2IterDefault), "PBKDF2-HFSCX256 iterations for --passphrase (1 to 100000000)")
	parseArgs(fs, args)
	resolveSecret(fs, "genpkey", "passphrase", passphraseFile, false)
	// TODO #380: parsed strictly and range-checked before any key is generated.
	xmssHeight := numFlag(fs, "xmss-height", xmssHeightS, 1, 20, 10)
	kdfIterations := numFlag(fs, "kdf-iterations", kdfIterationsS, 1, pbkdf2IterMax, pbkdf2IterDefault)

	if *algo == "" {
		fmt.Fprintln(os.Stderr, "genpkey: --algo required")
		hkxExit(1)
	}
	// TODO #376: a GIVEN passphrase must be non-empty.  Before #376 this read
	// --passphrase '' as no passphrase and wrote the key in the clear, and
	// accepted --kdf-iterations alone and ignored it.  Both are refused
	// before any key is generated.
	if isSet(fs, "passphrase") && *passphrase == "" {
		fmt.Fprintln(os.Stderr, "genpkey: --passphrase must not be empty")
		hkxExit(1)
	}
	if isSet(fs, "kdf-iterations") && !isSet(fs, "passphrase") {
		fmt.Fprintln(os.Stderr, "genpkey: --kdf-iterations requires --passphrase")
		hkxExit(1)
	}

	// TODO #379: every width comes from the parameter-set table.
	n := resolveKeyParams(*algo, isSet(fs, "bits"), *bitsS, isSet(fs, "level"), *levelS)

	var pem string
	var err error

	switch {
	case classicalAlgos[*algo]:
		// TODO #379: an unlisted --bits used to normalise silently to 256;
		// resolveKeyParams now refuses it by name.
		a := NewRandBitArray(n)
		C := GfPow(GfGenBA(n), a)
		pem, err = encodeClassicalPriv(a.BigInt(), C.BigInt(), n, *algo)

	case *algo == "hkex-rnl":
		// Ring dimension is independent of the key width (TODO #223); the
		// table's rows choose it (TODO #379).
		mBase  := RnlMPoly(n)
		aRand  := RnlRandPoly(n, RnlQ)
		mBlind := RnlPolyAdd(mBase, aRand, RnlQ)
		s, _   := RnlKeygen(mBlind, n, RnlQ, RnlP)
		nA     := NewRandBitArray(256).Bytes()  // Alice's contributory nonce (32 bytes)
		pem, err = encodeRNLPriv(s, mBlind, n, nA)

	case sternAlgos[*algo]:
		sternDemoWarning(n)
		if SternIsLong(n) {
			seed, e, _ := SternLKeygen(n)
			pem, err = encodeSternLKey(e, seed, n, algoToPrivLbl[*algo])
		} else {
			seed, e, _ := SternFKeygen(n)
			pem, err = encodeSternPriv(e, seed, n, *algo)
		}

	case *algo == "hpke-stern-kem":
		sup0, sup1, h0, h1, _ := QcMdpcKeygen(nil)
		pem, err = encodeKemPriv(sup0, sup1, h0, h1)

	case *algo == "hpke-rnl-kem":
		_, sk := RnlKemKeygen()
		pem, err = encodeRkemPriv(sk)

	case *algo == "hcred":
		fmt.Fprintln(os.Stderr, "WARNING: HCRED is a demonstration parameter set. Do not use for production.")
		mBase := RnlMPoly(n)
		aRand := RnlRandPoly(n, RnlQ)
		mBlind := RnlPolyAdd(mBase, aRand, RnlQ)
		s, C, eInt := HcredUserKeygen(mBlind, n)
		seedH := NewRandBitArray(n)
		syndr := HcredSyndrome(seedH, eInt, n)
		pem = encodeHcredPriv(s, C, mBlind, seedH, syndr, n)

	case *algo == "hpks-zkp-nl":
		// n comes from --bits, exactly as in the Python and Java CLIs (TODO
		// #281): an omitted --bits means ZkpNlDefaultN, because at R = 219 a ZKBoo proof is already
		// ~35 KB at n = 8, so a wider n is a deliberate choice.  An
		// out-of-range value is rejected by name rather than clamped: this
		// branch passed ZkpNlDefaultN as a literal and dropped the flag
		// silently until v6.7.0, so a caller asking for 64 got 8 and no error.
		// TODO #374: "unset" means the flag was not given, not that it equals
		// its default -- an explicit --bits 256 used to read as unset and wrote
		// an n = 8 key; it now fails the range check below.
		zkpN := ZkpNlDefaultN
		if n == -2 { // TODO #379: --bits is a string now, read as decimal digits
			v, perr := strconv.Atoi(*bitsS)
			ok := perr == nil && *bitsS != ""
			for _, ch := range *bitsS {
				ok = ok && ch >= '0' && ch <= '9'
			}
			if !ok || v <= 0 || v%2 != 0 || v > ZkpNlMaxN {
				fmt.Fprintf(os.Stderr,
					"genpkey hpks-zkp-nl: --bits must be a positive even integer <= %d, got %s\n",
					ZkpNlMaxN, *bitsS)
				hkxExit(1)
			}
			zkpN = v
		}
		A, B, y, kerr := ZkpNlKeygen(zkpN)
		if kerr != nil {
			fmt.Fprintln(os.Stderr, "genpkey:", kerr)
			hkxExit(1)
		}
		pem = encodeZkpNlPriv(A, B, y, zkpN)

	case *algo == "oprf":
		k, kerr := OprfKeygen(n)
		if kerr != nil {
			fmt.Fprintln(os.Stderr, "genpkey:", kerr)
			hkxExit(1)
		}
		kDer, e1 := derIntBig(k, n/8)
		nDer, e2 := derIntSmall(n)
		if e1 != nil || e2 != nil {
			fmt.Fprintln(os.Stderr, "genpkey: DER encode error")
			hkxExit(1)
		}
		seq, e3 := DerSeqEnc(kDer, nDer)
		if e3 != nil {
			fmt.Fprintln(os.Stderr, "genpkey: DER seq error")
			hkxExit(1)
		}
		pem = PemWrap(lblOprfPriv, seq)

	case *algo == "hpks-wots":
		otsRequireKeyFile("genpkey", *out, "--out") // TODO #420
		seed := NewRandBitArray(256).Bytes() // 32-byte master seed
		sd, e1 := derIntBig(new(big.Int).SetBytes(seed), 32)
		ld, e2 := derIntSmall(0) // leaf_idx = 0
		if e1 != nil || e2 != nil {
			fmt.Fprintln(os.Stderr, "genpkey: DER encode error")
			hkxExit(1)
		}
		seq, e3 := DerSeqEnc(sd, ld)
		if e3 != nil {
			fmt.Fprintln(os.Stderr, "genpkey: DER seq error")
			hkxExit(1)
		}
		pem = PemWrap(lblHpksWotsPriv, seq)
		wotsWriteIdx(*out, 0)
		fmt.Fprintln(os.Stderr, "HPKS-WOTS: ONE-TIME key — it may sign exactly one message.")

	case *algo == "hpks-xmss":
		otsRequireKeyFile("genpkey", *out, "--out") // TODO #420
		h := xmssHeight
		fmt.Fprintf(os.Stderr, "Generating XMSS tree (h=%d, %d leaves) — may take a moment...\n",
			h, 1<<uint(h))
		seed := NewRandBitArray(256).Bytes()
		kp := HpksXmssKeygen(seed, h)
		blob := make([]byte, 0, len(kp.LeafHashes)*32)
		for _, lh := range kp.LeafHashes {
			blob = append(blob, lh...)
		}
		sd, e1 := derIntBig(new(big.Int).SetBytes(seed), 32)
		hd, e2 := derIntSmall(h)
		id, e3 := derIntSmall(0) // next_idx = 0
		bd, e4 := derIntBig(new(big.Int).SetBytes(blob), len(blob))
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
			fmt.Fprintln(os.Stderr, "genpkey: DER encode error")
			hkxExit(1)
		}
		seq, e5 := DerSeqEnc(sd, hd, id, bd)
		if e5 != nil {
			fmt.Fprintln(os.Stderr, "genpkey: DER seq error")
			hkxExit(1)
		}
		pem = PemWrap(lblHpksXmssPriv, seq)
		xmssWriteIdx(*out, 0)

	default:
		fmt.Fprintf(os.Stderr, "genpkey: unknown algorithm %q\n", *algo)
		hkxExit(1)
	}

	if err != nil {
		die("genpkey", err)
	}
	// TODO #268.  Wrapping the finished PEM string keeps CLEARTEXT OFF DISK:
	// the plaintext only ever exists in memory.
	if *passphrase != "" {
		pem, err = encryptPEMText(pem, *passphrase, kdfIterations)
		if err != nil {
			die("genpkey", err)
		}
	}
	if err := writeString(*out, pem); err != nil {
		die("genpkey", err)
	}
}

// ── pkey ─────────────────────────────────────────────────────────────────────

// sternDemoWarning (TODO #488) is Stern-F's stderr warning, built from the
// key's own N and the paramSets table; the same words in all four CLIs.
func sternDemoWarning(n int) {
	sec, n128 := "not estimated", 0
	for _, r := range paramSets {
		if r.algo != "hpks-stern" {
			continue
		}
		if r.level == "128" {
			n128 = r.bits
		}
		if r.bits == n {
			sec = r.security
		}
	}
	if n >= n128 {
		fmt.Fprintf(os.Stderr, "WARNING: Stern-F at N=%d is the 128-bit parameter set, but the "+
			"implementation is demo-only (its secret-dependent steps are not all "+
			"constant-time). Do not use for production.\n", n)
		return
	}
	fmt.Fprintf(os.Stderr, "WARNING: Stern-F at N=%d is a demonstration parameter set "+
		"(estimated security: %s); the 128-bit set is N=%d "+
		"(genpkey --level 128). Do not use for production.\n", n, sec, n128)
}

// printParamLines is `pkey --text`'s closing lines, from the key's generated
// key_parameter_sets row (paramSets): `level` where the row has one, then
// `security` (TODO #386).  Nothing for a key no row describes (WOTS, XMSS).
func printParamLines(algo string, width int) {
	for _, r := range paramSets {
		if r.algo != algo || r.bits != width {
			continue
		}
		if r.level != "" {
			fmt.Printf("level     : %s\n", r.level)
		}
		fmt.Printf("security  : %s\n", r.security)
		return
	}
}

// pkeyEncrypt (TODO #487) seals an existing cleartext private key in the
// envelope genpkey --passphrase writes: the file's own bytes, so pkey --decrypt
// returns it unchanged.  The refusals read the same in all four CLIs.
func pkeyEncrypt(in, out string, passphrase *string, iters int) {
	fail := func(msg string) {
		fmt.Fprintln(os.Stderr, msg)
		hkxExit(1)
	}
	if in == "-" {
		fail("pkey --encrypt: --in must name a file")
	}
	if passphrase == nil {
		fail("pkey --encrypt: --passphrase required")
	}
	if *passphrase == "" {
		fail("pkey --encrypt: --passphrase must not be empty")
	}
	lbl, lerr := peekPEMLabel(in)
	if lerr != nil {
		die("pkey", lerr)
	}
	if strings.HasSuffix(lbl, " PUBLIC KEY") {
		fail(fmt.Sprintf("pkey: '%s' is a public key (pkey reads a private key)", lbl))
	}
	if lbl == lblEncPriv {
		fail(fmt.Sprintf("pkey --encrypt: %s is already a passphrase-encrypted private key", in))
	}
	if out != "-" {
		// By identity, so a second path or a hard link to the key is caught.
		si, e1 := os.Stat(in)
		so, e2 := os.Stat(out)
		if e1 == nil && e2 == nil && os.SameFile(si, so) {
			fail("pkey --encrypt: --out names the same file as --in")
		}
	}
	// The key must decode, and yield its public key, as pkey --pubout would.
	pkeyCheckOnly = true
	cmdPkey([]string{"--in", in, "--pubout"})
	pkeyCheckOnly = false
	data, err := readFile(in)
	if err != nil {
		die("pkey", err)
	}
	pem, err := encryptPEMText(string(data), *passphrase, iters)
	for i := range data {
		data[i] = 0
	}
	if err != nil {
		die("pkey --encrypt", err)
	}
	if werr := writeString(out, pem); werr != nil {
		die("pkey", werr)
	}
}

func cmdPkey(args []string) {
	fs := flag.NewFlagSet("pkey", flag.ContinueOnError)
	in     := fs.String("in", "", "Input private key file")
	pubout := fs.Bool("pubout", false, "Extract public key")
	text   := fs.Bool("text", false, "Print key fields")
	out    := fs.String("out", "-", "Output path")
	decrypt := fs.Bool("decrypt", false, "Decrypt a --passphrase-protected private key PEM (TODO #268)")
	encrypt := fs.Bool("encrypt", false, "Encrypt a cleartext private key PEM under --passphrase, as genpkey --passphrase writes it (TODO #487)")
	passphrase := fs.String("passphrase", "", "Passphrase for --decrypt or --encrypt")
	passphraseFile := fs.String("passphrase-file", "", "Read the passphrase from FILE (- = stdin) (TODO #396)")
	kdfIterationsS := fs.String("kdf-iterations", strconv.Itoa(pbkdf2IterDefault), "PBKDF2-HFSCX256 iterations for --encrypt (1 to 100000000)")
	parseArgs(fs, args)
	resolveSecret(fs, "pkey", "passphrase", passphraseFile, *in == "-", *encrypt)

	if *in == "" {
		fmt.Fprintln(os.Stderr, "pkey: --in required")
		hkxExit(1)
	}
	if isSet(fs, "kdf-iterations") && !*encrypt {
		fmt.Fprintln(os.Stderr, "pkey: --kdf-iterations requires --encrypt")
		hkxExit(1)
	}
	if *encrypt {
		if *decrypt || *pubout || *text {
			fmt.Fprintln(os.Stderr, "pkey --encrypt: give it alone, without --decrypt, --pubout or --text")
			hkxExit(1)
		}
		iters := numFlag(fs, "kdf-iterations", kdfIterationsS, 1, pbkdf2IterMax, pbkdf2IterDefault)
		var pass *string
		if isSet(fs, "passphrase") {
			pass = passphrase
		}
		pkeyEncrypt(*in, *out, pass, iters)
		return
	}
	// TODO #268: --decrypt reverses genpkey --passphrase, recovering the PEM
	// byte-for-byte so it can be fed to any other subcommand unmodified.  It is
	// its own mode, not a modifier of --pubout/--text, so it is handled before
	// the "specify --pubout or --text" check.
	if *decrypt {
		// TODO #376: '' is a passphrase here, so a key C or Java encrypted
		// under '' before #376 stays readable.
		if !isSet(fs, "passphrase") {
			fmt.Fprintln(os.Stderr, "pkey --decrypt: --passphrase required")
			hkxExit(1)
		}
		plain, derr := decryptPEMFile(*in, *passphrase)
		if derr != nil {
			die("pkey --decrypt", derr)
		}
		if werr := writeString(*out, plain); werr != nil {
			die("pkey", werr)
		}
		return
	}
	if isSet(fs, "passphrase") {
		fmt.Fprintln(os.Stderr, "pkey: --passphrase is only meaningful with --decrypt or --encrypt")
		hkxExit(1)
	}
	if !*pubout && !*text {
		fmt.Fprintln(os.Stderr, "pkey: specify --pubout or --text")
		hkxExit(1)
	}

	// Handle ZKP-NL private key (raw binary PEM — not DER SEQUENCE)
	{
		lbl, lerr := peekPEMLabel(*in)
		if lerr != nil {
			die("pkey", lerr)
		}
		// TODO #386: a public key is refused by label, in the same words in
		// all four CLIs.
		if strings.HasSuffix(lbl, " PUBLIC KEY") {
			fmt.Fprintf(os.Stderr, "pkey: '%s' is a public key (pkey reads a private key)\n", lbl)
			hkxExit(1)
		}
		if lbl == lblZkpNlPriv {
			body, rerr := readRawPEM(*in, lblZkpNlPriv)
			if rerr != nil {
				die("pkey", rerr)
			}
			A, B, y, zkpN, derr := decodeZkpNlPriv(body)
			if derr != nil {
				die("pkey", derr)
			}
			if *pubout {
				pemOut := encodeZkpNlPub(B, y, zkpN)
				if werr := writeString(*out, pemOut); werr != nil {
					die("pkey", werr)
				}
			} else {
				fmt.Printf("algorithm : hpks-zkp-nl\n")
				fmt.Printf("n         : %d\n", zkpN)
				nb := (zkpN + 7) / 8
				fmt.Printf("A (priv)  : %0*x\n", nb*2, A)
				fmt.Printf("B (pub)   : %0*x\n", nb*2, B)
				fmt.Printf("y (pub)   : %0*x\n", nb*2, y)
				printParamLines("hpks-zkp-nl", zkpN)
			}
			return
		}
		if lbl == lblHcredPriv {
			body, rerr := readRawPEM(*in, lblHcredPriv)
			if rerr != nil {
				die("pkey", rerr)
			}
			sPoly, cPoly, mPoly, seedH, syndr, hn, derr := decodeHcredPriv(body)
			if derr != nil {
				die("pkey", derr)
			}
			if *pubout {
				pemOut := encodeHcredPub(cPoly, mPoly, seedH, syndr, hn)
				if werr := writeString(*out, pemOut); werr != nil {
					die("pkey", werr)
				}
			} else {
				fmt.Printf("algorithm : hcred\n")
				fmt.Printf("n         : %d\n", hn)
				// seed_H and the syndrome as big-endian integers, as the
				// other three print them (TODO #386)
				fmt.Printf("seed_H    : %0*x\n", hn/4, seedH.BigInt())
				fmt.Printf("syndr     : %0*x\n", hn/8, syndr)
				fmt.Printf("W (weight): %d\n", CountBits(HcredPhi(sPoly)))
				printParamLines("hcred", hn)
			}
			return
		}
	}

	label, ints, err := readPEMInts(*in)
	if err != nil {
		die("pkey", err)
	}
	algo := privToAlgo[label]
	if algo == "" {
		fmt.Fprintf(os.Stderr, "pkey: unrecognised PEM label %q\n", label)
		hkxExit(1)
	}

	if *pubout {
		var pem string

		switch {
		case classicalAlgos[algo]:
			n := gfWidth(bytesToInt(ints[2]), "pkey")
			pub := new(big.Int).SetBytes(ints[1])
			pem, err = encodeClassicalPub(pub, n, algo)

		case algo == "hkex-rnl":
			n := rnlWireN(ints[2], "pkey")
			s      := unpackPolyRaw(ints[0], n, 4)
			mBlind := unpackPolyRaw(ints[1], n, 4)
			ms     := RnlPolyMul(mBlind, s, RnlQ, n)
			C      := RnlRound(ms, RnlQ, RnlP)
			var nA []byte
			if len(ints) >= 4 {
				nA = padLeftN(ints[3], 32)
			}
			pem, err = encodeRNLPub(C, mBlind, n, nA)

		case sternAlgos[algo]:
			n    := sternWireN(ints[2], "pkey")
			if SternIsLong(n) {
				e    := sternLField(ints[0], n, "e", "pkey")
				seed := sternLField(ints[1], n, "seed", "pkey")
				pem, err = encodeSternLKey(SternLSyndrome(seed, e), seed, n, algoToPubLbl[algo])
				break
			}
			e    := NewBitArray(n, new(big.Int).SetBytes(ints[0]))
			seed := NewBitArray(n, new(big.Int).SetBytes(ints[1]))
			syn  := SternSyndrome(seed, e)
			pem, err = encodeSternPub(syn, seed, n, algo)

		case algo == "hpks-wots":
			seed := fitBytes(ints[0], 32, "WOTS seed", "pkey")
			var leafIdx uint32
			if len(ints) >= 2 {
				leafIdx = uint32(wireInt(ints[1], "WOTS leaf index", "pkey"))
			}
			_, pk := HpksWotsKeygen(seed, leafIdx)
			pem = encodeWotsBlobPEM(pk, lblHpksWotsPub)

		case algo == "hpks-xmss":
			// h sizes `1 << h` leaves and the 32-bytes-per-leaf blob behind them.
			h := bounded(wireInt(ints[1], "XMSS height", "pkey"), 1, xmssMaxH,
				"XMSS height", "pkey")
			numLeaves := 1 << uint(h)
			blob := alignBlob(ints[3], numLeaves*32)
			leafHashes := make([][]byte, numLeaves)
			for i := 0; i < numLeaves; i++ {
				leafHashes[i] = blob[i*32 : (i+1)*32]
			}
			root := HaccumRoot(leafHashes)
			rd, e1 := derIntBig(new(big.Int).SetBytes(root), 32)
			hd, e2 := derIntSmall(h)
			if e1 != nil || e2 != nil {
				fmt.Fprintln(os.Stderr, "pkey: DER encode error")
				hkxExit(1)
			}
			seq, e3 := DerSeqEnc(rd, hd)
			if e3 != nil {
				die("pkey", e3)
			}
			pem = PemWrap(lblHpksXmssPub, seq)

		case algo == "hpke-stern-kem":
			_, _, h0, h1 := decodeKemPriv(ints)
			inv, ok := QcMdpcInv(h0)
			if !ok {
				fmt.Fprintln(os.Stderr, "pkey: h0 not invertible")
				hkxExit(1)
			}
			pem, err = encodeKemPub(QcMdpcMul(h1, inv))

		case algo == "hpke-rnl-kem":
			// The private key is the seed pair; the public key is re-derived.
			sk := decodeRkemPriv(ints)
			pk, _ := RnlKemKeygenDet(sk[:32], sk[32:])
			pem, err = encodeRkemPub(pk)

		default:
			if pkeyCheckOnly && algo == "oprf" {
				// decoded as --text decodes it; it has no public half
				on := gfWidth(wireInt(ints[1], "n", lblOprfPriv), lblOprfPriv)
				fitBytes(ints[0], on/8, "OPRF key", "pkey")
				return
			}
			// TODO #374: an OPRF server key has no public half; any other
			// label reaching here wrote an empty file and exited 0.
			fmt.Fprintf(os.Stderr, "pkey --pubout: %s has no public key\n", algo)
			hkxExit(1)
		}

		if err != nil {
			die("pkey", err)
		}
		if err := writeString(*out, pem); err != nil {
			die("pkey", err)
		}
		return
	}

	// --text
	switch {
	case classicalAlgos[algo]:
		n    := gfWidth(bytesToInt(ints[2]), "pkey")
		priv := new(big.Int).SetBytes(ints[0])
		pub  := new(big.Int).SetBytes(ints[1])
		fmt.Printf("algorithm : %s\n", algo)
		fmt.Printf("bits      : %d\n", n)
		fmt.Printf("private   : %0*x\n", n/4, priv)
		fmt.Printf("public    : %0*x\n", n/4, pub)
		printParamLines(algo, n)

	case algo == "hkex-rnl":
		n      := rnlWireN(ints[2], "pkey")
		s      := unpackPolyRaw(ints[0], n, 4)
		mBlind := unpackPolyRaw(ints[1], n, 4)
		ms     := RnlPolyMul(mBlind, s, RnlQ, n)
		C      := RnlRound(ms, RnlQ, RnlP)
		fmt.Printf("algorithm : hkex-rnl\n")
		fmt.Printf("n         : %d\n", n)
		fmt.Printf("s_packed  : %x\n", packPoly(s, 4))
		fmt.Printf("C_packed  : %x\n", packPoly(C, 2))
		if len(ints) >= 4 {
			fmt.Printf("n_A       : %x\n", padLeftN(ints[3], 32))
		}
		printParamLines(algo, n)

	case sternAlgos[algo]:
		n    := sternWireN(ints[2], "pkey")
		eBig := new(big.Int).SetBytes(ints[0])
		sBig := new(big.Int).SetBytes(ints[1])
		fmt.Printf("algorithm : %s\n", algo)
		fmt.Printf("n         : %d\n", n)
		fmt.Printf("e_int     : %0*x\n", n/4, eBig)
		fmt.Printf("seed      : %0*x\n", n/4, sBig)
		printParamLines(algo, n)

	// TODO #374: the four cases below were missing, so --text printed nothing
	// and exited 0 for these keys; an unhandled label now fails.
	case algo == "hpke-stern-kem":
		decodeKemPriv(ints) // validates the key
		fmt.Printf("algorithm : %s\n", algo)
		fmt.Printf("r         : %d\n", QcMdpcR)
		fmt.Printf("d         : %d\n", QcMdpcD)
		printParamLines(algo, -1)

	case algo == "hpke-rnl-kem":
		decodeRkemPriv(ints) // validates the key
		fmt.Printf("algorithm : %s\n", algo)
		fmt.Printf("n         : %d\n", RnlN)
		fmt.Printf("p         : %d\n", RnlKemP)
		fmt.Printf("T         : %d\n", RnlKemT)
		printParamLines(algo, -1)

	case algo == "hpks-wots":
		fitBytes(ints[0], 32, "WOTS seed", "pkey")
		var leafIdx uint32
		if len(ints) >= 2 {
			leafIdx = uint32(wireInt(ints[1], "WOTS leaf index", "pkey"))
		}
		fmt.Printf("algorithm : %s\n", algo)
		fmt.Printf("leaf_idx  : %d\n", leafIdx)

	case algo == "hpks-xmss":
		h := bounded(wireInt(ints[1], "XMSS height", "pkey"), 1, xmssMaxH,
			"XMSS height", "pkey")
		numLeaves := 1 << uint(h)
		blob := alignBlob(ints[3], numLeaves*32)
		leafHashes := make([][]byte, numLeaves)
		for i := 0; i < numLeaves; i++ {
			leafHashes[i] = blob[i*32 : (i+1)*32]
		}
		fmt.Printf("algorithm : %s\n", algo)
		fmt.Printf("h         : %d (%d leaves)\n", h, numLeaves)
		fmt.Printf("root      : %x\n", HaccumRoot(leafHashes))

	case algo == "oprf":
		// TODO #385: the key's own width (it printed genpkeyDefaultBits).
		on := gfWidth(wireInt(ints[1], "n", lblOprfPriv), lblOprfPriv)
		fitBytes(ints[0], on/8, "OPRF key", "pkey")
		fmt.Printf("algorithm : %s\n", algo)
		fmt.Printf("bits      : %d\n", on)
		printParamLines(algo, on)

	default:
		fmt.Fprintf(os.Stderr, "pkey --text: no text form for %s\n", algo)
		hkxExit(1)
	}
}

// ── kex ──────────────────────────────────────────────────────────────────────

// TODO #456: the responder step takes no --our.  It publishes hint[i], a 2-bit
// readout of (s_B * lift(C_A))[i] for n/2 coefficients, and C_A is PEER-SUPPLIED,
// so a REUSED s_B is recovered outright -- three handshakes whose C_A's are each
// individually uniform over Z_p^n suffice, and no per-element guard sees it.  The
// responder never needed a stored key: C_B = round_p(m_A * s_B) is derived from
// ALICE's m_blind.  Refusing --our rather than ignoring it keeps an old script
// from silently passing a key that is no longer read.
func kexNoResponderKey(algo, our string) {
	if our != "" {
		fmt.Fprintf(os.Stderr, "kex %s: the responder step takes no --our "+
			"(TODO #456): its HKEX-RNL private key is sampled per handshake "+
			"and discarded, so there is no key to reuse.  Re-run without "+
			"--our; `--their` stays the peer's PUBLIC KEY and `--out` the "+
			"RESPONSE PEM.  (--our is still required for the initiator's "+
			"completing step, where `--their` is a RESPONSE PEM.)\n", algo)
		hkxExit(1)
	}
}

// The steps that DO read a stored key: --our stopped being checked up front
// when the responder stopped taking one (TODO #456).
func kexRequireOur(algo, our, role string) {
	if our == "" {
		fmt.Fprintf(os.Stderr, "kex %s: --our required (%s)\n", algo, role)
		hkxExit(1)
	}
}

func cmdKex(args []string) {
	fs  := flag.NewFlagSet("kex", flag.ContinueOnError)
	algo := fs.String("algo", "", "Algorithm (hkex-gf|hkex-rnl|hybrid-rnl-stern)")
	our  := fs.String("our", "", "Our private key file")
	their := fs.String("their", "", "Their public key or response file")
	out  := fs.String("out", "-", "Output path")
	kdf  := fs.String("kdf", "", "KDF applied to raw shared secret (none|hfscx-256|sp800227; sp800227 is hkex-rnl only; both sides must match)")
	theirKem := fs.String("their-kem", "", "hybrid-rnl-stern: Alice's HPKE-Stern-KEM public key (Bob step)")
	ourKem   := fs.String("our-kem", "", "hybrid-rnl-stern: Alice's own HPKE-Stern-KEM private key (Alice step)")
	parseArgs(fs, args)
	checkKeyLabels("kex", fs) // TODO #366

	if *algo == "" || *their == "" {
		fmt.Fprintln(os.Stderr, "kex: --algo, --their required")
		hkxExit(1)
	}
	// TODO #456: --our is not required here any more, because the RESPONDER
	// step does not take one -- its HKEX-RNL private key is sampled per
	// handshake.  Every step that still reads a stored key requires it itself,
	// and the responder step refuses one (kexNoResponderKey).
	// TODO #269: `none` is Python's DEFAULT value for this flag and was a hard
	// error here, so a command line copied from the Python CLI's own help text
	// failed against this one. Accept it, and normalise it to the empty string so
	// applyKDF below keeps reading "" as "no post-hash". Anything else is still
	// refused.  `sp800227` (TODO #165, ported by #442) binds the public
	// transcript into an HKEX-RNL session key (rnlSp800227KDF); applyKDF leaves
	// it alone, so only the hkex-rnl branch below applies it.
	if *kdf == "none" {
		*kdf = ""
	} else if *kdf == "sp800227" {
		if *algo != "hkex-rnl" {
			fmt.Fprintln(os.Stderr, "kex: --kdf sp800227 is only defined for --algo hkex-rnl (TODO #165)")
			hkxExit(1)
		}
	} else if *kdf != "" && *kdf != "hfscx-256" {
		fmt.Fprintf(os.Stderr, "kex: unsupported --kdf value %q (choices: none, hfscx-256, sp800227)\n", *kdf)
		hkxExit(1)
	}

	// applyKDF returns a new BitArray with HFSCX-256 applied when --kdf is set.
	// TODO #389: the result is the WHOLE 256-bit digest at every input width
	// (it used to be reduced to the low n bits below 256); kex hkex-gf labels it
	// n = 256, as HKEX-RNL's session key already is (rnlSessionBits).
	applyKDF := func(ba *BitArray, n int) *BitArray {
		if *kdf != "hfscx-256" {
			return ba
		}
		_ = n
		digest := Hfscx256(ba.Bytes(), nil)
		return NewBitArray(256, new(big.Int).SetBytes(digest))
	}

	switch *algo {
	case "hkex-gf":
		kexRequireOur("hkex-gf", *our, "our HKEX-GF private key")
		_, ourInts, err := readPEMInts(*our)
		if err != nil {
			die("kex", err)
		}
		_, theirInts, err := readPEMInts(*their)
		if err != nil {
			die("kex", err)
		}

		n    := gfWidth(bytesToInt(ourInts[2]), "kex")
		// TODO #383: a peer key at another width is refused, not reduced into ours
		if tn := new(big.Int).SetBytes(theirInts[len(theirInts)-1]); !tn.IsInt64() || tn.Int64() != int64(n) {
			die("kex", fmt.Errorf("their public key n is %s, our private key n is %d", tn, n))
		}
		priv := NewBitArray(n, new(big.Int).SetBytes(ourInts[0]))
		pub  := NewBitArray(n, new(big.Int).SetBytes(theirInts[0]))
		if !GfPubIsValid(pub) {
			die("kex", errors.New("their public key is the GF(2^n)* identity/zero element (rejected: degenerate key)"))
		}

		skBA := applyKDF(GfPow(pub, priv), n)
		skBits := n
		if *kdf == "hfscx-256" {
			skBits = 256 // TODO #389: the whole digest, labelled at its own width
		}
		pem, err := encodeSessionKey(skBA, skBits)
		if err != nil {
			die("kex", err)
		}
		if err := writeString(*out, pem); err != nil {
			die("kex", err)
		}

	case "hkex-rnl":
		theirLabel, theirInts, err := readPEMInts(*their)
		if err != nil {
			die("kex", err)
		}

		switch theirLabel {
		case lblHkexRNLPub:
			// ── Step 1: Bob responds to Alice's public key ─────────────
			kexNoResponderKey("hkex-rnl", *our)
			n   := rnlWireN(theirInts[2], "kex")
			C_A := unpackPolyRaw(theirInts[0], n, 2)
			m_A := unpackPolyRaw(theirInts[1], n, 4)

			// Extract Alice's contributory nonce n_A (field 3 of her public key)
			var n_A []byte
			if len(theirInts) >= 4 {
				n_A = padLeftN(theirInts[3], 32)
			} else {
				n_A = make([]byte, 32)
			}

			if !RnlValidateMBlind(m_A, RnlQ) {
				fmt.Fprintln(os.Stderr, "kex hkex-rnl: peer m_blind failed entropy check — possible substitution attack")
				hkxExit(1)
			}

			// TODO #456: sample (s_B, C_B = round_p(m_A * s_B)) for THIS
			// handshake.  A stored s_B would be recovered from the hint.
			s_B, C_B := RnlKeygen(m_A, n, RnlQ, RnlP)

			// Compute K_B and reconciliation hint
			if !RnlValidatePub(C_A) {
				die("kex hkex-rnl", errors.New("peer C failed entropy check (rejected: degenerate key)"))
			}
			K_B_raw, hint := RnlAgree(s_B, C_A, RnlQ, RnlP, RnlPP, n, rnlKeyBits(n), nil)

			// Bob's contributory nonce n_B
			n_B := NewRandBitArray(256).Bytes()

			// Contributory KDF: final_key = HFSCX-256(K_B_raw || n_A || n_B)
			K_B := rnlContributoryKDF(K_B_raw, rnlKeyBits(n), n_A, n_B)
			if *kdf == "sp800227" {
				K_B = rnlSp800227KDF(K_B, C_A, m_A, C_B, rnlHintToBytes(hint, n), n)
			} else {
				K_B = applyKDF(K_B, rnlSessionBits(n))
			}

			pem, err := encodeRNLResponse(K_B, C_B, hint, n, n_B)
			if err != nil {
				die("kex", err)
			}
			if err := writeString(*out, pem); err != nil {
				die("kex", err)
			}

		case lblRnlResp:
			// ── Step 2: Alice completes the handshake ───────────────────
			kexRequireOur("hkex-rnl", *our, "the initiator's own HKEX-RNL private key")
			_, ourInts, err := readPEMInts(*our)
			if err != nil {
				die("kex", err)
			}
			n   := rnlWireN(ourInts[2], "kex")
			rnlSameRing(n, theirInts[3], "kex")
			s_A := unpackPolyRaw(ourInts[0], n, 4)
			m_A := unpackPolyRaw(ourInts[1], n, 4)
			C_B := unpackPolyRaw(theirInts[1], n, 2)

			// Extract Alice's n_A from her private key (field 3)
			var n_A []byte
			if len(ourInts) >= 4 {
				n_A = padLeftN(ourInts[3], 32)
			} else {
				n_A = make([]byte, 32)
			}

			// Extract Bob's n_B from RESPONSE (field 5)
			var n_B []byte
			if len(theirInts) >= 6 {
				n_B = padLeftN(theirInts[5], 32)
			} else {
				n_B = make([]byte, 32)
			}

			// Decode hint: DER bytes are big-endian (Python compat);
			// right-align to n/8 bytes then reverse to Go LSB-first order.
			hintRaw := theirInts[2]
			hintN   := n / 8
			hintBuf := make([]byte, hintN)
			if len(hintRaw) > hintN {
				hintRaw = hintRaw[len(hintRaw)-hintN:]
			}
			copy(hintBuf[hintN-len(hintRaw):], hintRaw)
			for i, j := 0, hintN-1; i < j; i, j = i+1, j-1 {
				hintBuf[i], hintBuf[j] = hintBuf[j], hintBuf[i]
			}

			if !RnlValidatePub(C_B) {
				die("kex hkex-rnl", errors.New("peer C failed entropy check (rejected: degenerate key)"))
			}
			K_A_raw, _ := RnlAgree(s_A, C_B, RnlQ, RnlP, RnlPP, n, rnlKeyBits(n), hintBuf)

			// Contributory KDF: final_key = HFSCX-256(K_A_raw || n_A || n_B)
			K_A := rnlContributoryKDF(K_A_raw, rnlKeyBits(n), n_A, n_B)
			if *kdf == "sp800227" {
				// C_A is not in the response: re-derive it as Python does.
				C_A := RnlRound(RnlPolyMul(m_A, s_A, RnlQ, n), RnlQ, RnlP)
				K_A = rnlSp800227KDF(K_A, C_A, m_A, C_B, rnlHintToBytes(hintBuf, n), n)
			} else {
				K_A = applyKDF(K_A, rnlSessionBits(n))
			}
			pem, err := encodeSessionKey(K_A, rnlSessionBits(n))
			if err != nil {
				die("kex", err)
			}
			if err := writeString(*out, pem); err != nil {
				die("kex", err)
			}

		default:
			fmt.Fprintf(os.Stderr,
				"kex hkex-rnl: --their must be HKEX-RNL PUBLIC KEY or RESPONSE PEM (got %q)\n",
				theirLabel)
			hkxExit(1)
		}

	case "hybrid-rnl-stern":
		// TODO #167 (port of TODO #162): hybrid HKEX-RNL (lattice) + HPKE-Stern-KEM/
		// QC-MDPC (code-based) combiner, per SP 800-227 §4.6's IND-CCA-preserving shape.
		theirLabel, theirInts, err := readPEMInts(*their)
		if err != nil {
			die("kex", err)
		}

		switch theirLabel {
		case lblHkexRNLPub:
			// ── Step 1: Bob responds — encapsulator for both components ──────
			if *theirKem == "" {
				fmt.Fprintln(os.Stderr, "kex hybrid-rnl-stern: --their-kem required (Alice's HPKE-Stern-KEM public key)")
				hkxExit(1)
			}
			kexNoResponderKey("hybrid-rnl-stern", *our)
			n   := rnlWireN(theirInts[2], "kex")
			C_A := unpackPolyRaw(theirInts[0], n, 2)
			m_A := unpackPolyRaw(theirInts[1], n, 4)

			var n_A []byte
			if len(theirInts) >= 4 {
				n_A = padLeftN(theirInts[3], 32)
			} else {
				n_A = make([]byte, 32)
			}

			if !RnlValidateMBlind(m_A, RnlQ) {
				fmt.Fprintln(os.Stderr, "kex hybrid-rnl-stern: peer m_blind failed entropy check — possible substitution attack")
				hkxExit(1)
			}

			_, kemInts, err := readPEMInts(*theirKem)
			if err != nil {
				die("kex", err)
			}
			hPub := decodeKemPub(kemInts)
			rQC  := QcMdpcR

			// TODO #456: the RNL half's responder keypair, sampled per handshake.
			s_B, C_B := RnlKeygen(m_A, n, RnlQ, RnlP)

			if !RnlValidatePub(C_A) {
				die("kex hybrid-rnl-stern", errors.New("peer C failed entropy check (rejected: degenerate key)"))
			}
			K1_raw, hint := RnlAgree(s_B, C_A, RnlQ, RnlP, RnlPP, n, rnlKeyBits(n), nil)
			n_B := NewRandBitArray(256).Bytes()
			K1_ba := rnlContributoryKDF(K1_raw, rnlKeyBits(n), n_A, n_B)
			K1_ba = applyKDF(K1_ba, rnlSessionBits(n))

			syn, c1, K2 := QcMdpcEncap(hPub, nil)

			hintUsed := rnlHintToBytes(hint, n)
			K := hybridRnlSternCombine(K1_ba.BigInt(), K2, C_A, m_A, C_B, hintUsed, hPub, syn, c1, n, rQC)

			pem, err := encodeHybridResponse(K, C_B, n/2, hint, n, n_B, syn, c1, rQC)
			if err != nil {
				die("kex", err)
			}
			if err := writeString(*out, pem); err != nil {
				die("kex", err)
			}

		case lblHybridResp:
			// ── Step 2: Alice completes — decapsulator for the KEM component ─
			kexRequireOur("hybrid-rnl-stern", *our, "the initiator's own HKEX-RNL private key")
			if *ourKem == "" {
				fmt.Fprintln(os.Stderr, "kex hybrid-rnl-stern: --our-kem required (Alice's own HPKE-Stern-KEM private key)")
				hkxExit(1)
			}
			_, ourInts, err := readPEMInts(*our)
			if err != nil {
				die("kex", err)
			}
			n   := rnlWireN(ourInts[2], "kex")
			s_A := unpackPolyRaw(ourInts[0], n, 4)
			m_A := unpackPolyRaw(ourInts[1], n, 4)

			var n_A []byte
			if len(ourInts) >= 4 {
				n_A = padLeftN(ourInts[3], 32)
			} else {
				n_A = make([]byte, 32)
			}

			_, C_B, hintPacked, nResp, n_B, syn, c1, rQC := decodeHybridResponse(theirInts)
			if n != nResp {
				fmt.Fprintf(os.Stderr, "Ring size mismatch: ours n=%d, response n=%d\n", n, nResp)
				hkxExit(1)
			}

			_, kemInts, err := readPEMInts(*ourKem)
			if err != nil {
				die("kex", err)
			}
			sup0, sup1, h0, h1 := decodeKemPriv(kemInts)
			h0Inv, ok := QcMdpcInv(h0)
			if !ok {
				fmt.Fprintln(os.Stderr, "kex hybrid-rnl-stern: h0 not invertible")
				hkxExit(1)
			}
			hPub := QcMdpcMul(h1, h0Inv)

			ms  := RnlPolyMul(m_A, s_A, RnlQ, n)
			C_A := RnlRound(ms, RnlQ, RnlP)

			if !RnlValidatePub(C_B) {
				die("kex hybrid-rnl-stern", errors.New("peer C failed entropy check (rejected: degenerate key)"))
			}
			K1_raw, _ := RnlAgree(s_A, C_B, RnlQ, RnlP, RnlPP, n, rnlKeyBits(n), hintPacked)
			K1_ba := rnlContributoryKDF(K1_raw, rnlKeyBits(n), n_A, n_B)
			K1_ba = applyKDF(K1_ba, rnlSessionBits(n))

			// Implicit rejection (TODO #235): decapsulation always yields a
			// key.  A DFR event or a corrupt ciphertext now shows up as a
			// session key Bob disagrees with, never as an error here.
			K2 := QcMdpcDecapBgf(syn, c1, sup0, sup1)

			hintUsed := rnlHintToBytes(hintPacked, n)
			K := hybridRnlSternCombine(K1_ba.BigInt(), K2, C_A, m_A, C_B, hintUsed, hPub, syn, c1, n, rQC)

			pem, err := encodeSessionKey(NewBitArray(256, K), rnlSessionBits(n))
			if err != nil {
				die("kex", err)
			}
			if err := writeString(*out, pem); err != nil {
				die("kex", err)
			}

		default:
			fmt.Fprintf(os.Stderr,
				"kex hybrid-rnl-stern: --their must be HKEX-RNL PUBLIC KEY or HYBRID-RNL-STERN RESPONSE PEM (got %q)\n",
				theirLabel)
			hkxExit(1)
		}

	default:
		fmt.Fprintf(os.Stderr, "kex: unsupported algorithm %q\n", *algo)
		hkxExit(1)
	}
}

// ── dgst ─────────────────────────────────────────────────────────────────────

func cmdDgst(args []string) {
	fs := flag.NewFlagSet("dgst", flag.ContinueOnError)
	algo := fs.String("algo", "hfscx-256", "Digest algorithm")
	in   := fs.String("in", "-", "Input file (- = stdin)")
	out  := fs.String("out", "-", "Output: - = hex to stdout; path = DIGEST PEM")
	parseArgs(fs, args)

	data, err := readFile(*in)
	if err != nil {
		die("dgst", err)
	}

	var digest []byte
	switch *algo {
	case "hfscx-256":
		digest = Hfscx256(data, nil)
	case "hfscx-256-ds":
		digest = Hfscx256DS(0x01, data, nil)
	default:
		fmt.Fprintf(os.Stderr, "dgst: unsupported algorithm %q\n", *algo)
		hkxExit(1)
	}

	if *out == "-" {
		fmt.Println(hex.EncodeToString(digest))
		return
	}

	digestBig := new(big.Int).SetBytes(digest)
	a, err := derIntBig(digestBig, 32)
	if err != nil {
		die("dgst", err)
	}
	seq, err := DerSeqEnc(a)
	if err != nil {
		die("dgst", err)
	}
	pem := PemWrap(lblDigest, seq)
	if err := writeString(*out, pem); err != nil {
		die("dgst", err)
	}
}

// ── rand — HDRBG deterministic byte generation (TODO #119) ───────────────────
//
// Deterministic DRBG (NOT an OS entropy source): identical seed +
// personalization + byte count yield byte-identical output across the
// Python, C, and Go CLIs.  State can be checkpointed to a
// 'HERRADURA HDRBG STATE' PEM (state[32], blocks) and resumed.

func encodeHdrbgState(d *HDrbg) string {
	sd, _ := derIntBig(new(big.Int).SetBytes(d.DrbgState()), 32)
	bd, _ := derIntSmall(int(d.Blocks))
	seq, _ := DerSeqEnc(sd, bd)
	return PemWrap(lblHdrbg, seq)
}

func loadHdrbgState(path string) *HDrbg {
	label, ints, err := readPEMInts(path)
	if err != nil {
		die("rand", err)
	}
	if label != lblHdrbg {
		fmt.Fprintf(os.Stderr, "rand: expected HDRBG STATE PEM, got %q\n", label)
		hkxExit(1)
	}
	if len(ints) < 2 {
		fmt.Fprintln(os.Stderr, "rand: malformed HDRBG state")
		hkxExit(1)
	}
	state := fitBytes(ints[0], 32, "HDRBG state", "rand")
	return DrbgFromState(state, uint64(bytesToInt(ints[1])))
}

func cmdRand(args []string) {
	fs := flag.NewFlagSet("rand", flag.ContinueOnError)
	seed   := fs.String("seed", "", "Seed/entropy file to instantiate the DRBG")
	state  := fs.String("state", "", "HDRBG STATE PEM to resume from and/or update")
	pers   := fs.String("personalization", "", "Personalization string (with --seed only)")
	reseed := fs.String("reseed", "", "Entropy file to fold into the state before generating")
	nbytesS := fs.String("bytes", "", "Number of output bytes to generate (0 to 33554432)")
	asHex  := fs.Bool("hex", false, "Hex-encode the output instead of raw bytes")
	out    := fs.String("out", "-", "Output file (default: - = stdout)")
	parseArgs(fs, args)

	var d *HDrbg
	switch {
	case *seed != "":
		sbuf, err := readFile(*seed)
		if err != nil {
			die("rand", err)
		}
		d = DrbgSeed(sbuf, []byte(*pers))
	case *state != "":
		d = loadHdrbgState(*state)
	default:
		fmt.Fprintln(os.Stderr, "rand: one of --seed or --state is required")
		hkxExit(1)
	}

	if *reseed != "" {
		rbuf, err := readFile(*reseed)
		if err != nil {
			die("rand", err)
		}
		d.DrbgReseed(rbuf)
	}

	// TODO #269: -1 was doing double duty as "not given" and as a value, so
	// `--bytes -1` fell through to "nothing to do" while Python, C and Java all
	// report "--bytes must be non-negative".  isSet distinguishes the two, which
	// is what the other three get for free from argparse / an explicit NULL check.
	// TODO #380: at most one seed's worth of output (DrbgMaxBlocks blocks),
	// the most a single request can ever return; -1 means "not given".
	nbytes := numFlag(fs, "bytes", nbytesS, 0, DrbgMaxBlocks*32, -1)
	if nbytes >= 0 {
		outBytes, ok := d.DrbgGenerate(nbytes)
		if !ok {
			fmt.Fprintln(os.Stderr, "rand: output limit reached — reseed required")
			hkxExit(1)
		}
		var data []byte
		if *asHex {
			data = []byte(hex.EncodeToString(outBytes) + "\n")
		} else {
			data = outBytes
		}
		if *out == "-" {
			os.Stdout.Write(data)
		} else if err := writeBytes(*out, data); err != nil {
			die("rand", err)
		}
	} else if *reseed == "" {
		fmt.Fprintln(os.Stderr, "rand: nothing to do (specify --bytes and/or --reseed)")
		hkxExit(1)
	}

	if *state != "" {
		if err := writeString(*state, encodeHdrbgState(d)); err != nil {
			die("rand", err)
		}
	}
}

// ── Key loading helper (for enc/dec) ─────────────────────────────────────────

// loadKey loads a session key from a SESSION KEY PEM, HKEX-RNL RESPONSE PEM,
// or a plain-text 0x... hex string.  Returns (key, nbits).
//
// The hex form's width is set by its DIGIT COUNT, rounded up to a multiple of
// 32 (at least 32), never by its value (TODO #355): 64 hex digits are a 256-bit
// key even when the top digits are zero.  All four CLIs apply the same rule.
func loadKey(path string) (*big.Int, int, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, 0, err
	}
	s := strings.TrimSpace(string(data))
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		digits := s[2:]
		if digits == "" || strings.Trim(digits, "0123456789abcdefABCDEF") != "" {
			return nil, 0, fmt.Errorf("%s: invalid hex key (expected 0x followed by hex digits)", path)
		}
		v, _ := new(big.Int).SetString(digits, 16)
		nb := ((4*len(digits) + 31) / 32) * 32
		if nb < 32 {
			nb = 32
		}
		if nb > BAMaxBits {
			return nil, 0, fmt.Errorf("%s: hex key is %d-bit; the maximum is %d", path, nb, BAMaxBits)
		}
		return v, nb, nil
	}
	label, der, err := PemUnwrap(s)
	if err != nil {
		return nil, 0, err
	}
	ints, enc, err := derParseLabeled(label, der)
	if err == nil {
		err = checkDerItems(label, ints)
	}
	if err == nil {
		err = checkDerCaps(label, ints, enc)
	}
	if err != nil {
		return nil, 0, err
	}
	switch label {
	case lblSession:
		// TODO #367: the width sizes every BitArray the key builds; 0 or 7
		// panicked in NewZero (E_WIDTH).
		bits := new(big.Int).SetBytes(ints[1])
		if !bits.IsInt64() || bits.Int64() < 16 || bits.Int64() > BAMaxBits || bits.Int64()%8 != 0 {
			return nil, 0, fmt.Errorf("%s: session key width is %s (expected a multiple of 8, 16..%d)",
				path, bits, BAMaxBits)
		}
		return new(big.Int).SetBytes(ints[0]), int(bits.Int64()), nil
	case lblRnlResp:
		// ints[3] is the RING dimension, which since TODO #223 is no longer the
		// key width — the ring is 1024 while the derived key stays 256 bits.
		// Returning it raw made `enc` use a 1024-bit key width against a SESSION
		// KEY PEM's 256, so a cross-party HSKE round trip failed.  The derived
		// key is 256 bits at every ring dimension (TODO #228).
		return new(big.Int).SetBytes(ints[0]), rnlSessionBits(bytesToInt(ints[3])), nil
	}
	return nil, 0, fmt.Errorf("loadKey: expected SESSION KEY or HKEX-RNL RESPONSE PEM, got %q", label)
}

// ── Ciphertext encoding helpers ───────────────────────────────────────────────

// encodeSymCT encodes a symmetric ciphertext (HSKE / HSKE-NL-A1 / HSKE-NL-A2).
// For HSKE-NL-A1 pass nonce != nil to include format tag 1 + nonce field;
// all other algos use format tag 0 (no nonce).
func encodeSymCT(algo string, E *big.Int, n int, nonce *big.Int) (string, error) {
	return encodeSymCTTag(algo, E, n, nonce, nil)
}

// encodeSymCTTag: authTag != nil selects AEAD format tag 2 (TODO #95):
// SEQ(2, nonce, E, tag, nbits).
func encodeSymCTTag(algo string, E *big.Int, n int, nonce, authTag *big.Int) (string, error) {
	nb := n / 8
	var items [][]byte
	if (algo == "hske-nla1" || algo == "hske-nla3") && nonce != nil && authTag != nil {
		tag, _ := derIntSmall(2)
		nd, _  := derIntBig(nonce, nb)
		ed, _  := derIntBig(E, nb)
		td, _  := derIntBig(authTag, 32)
		nn, _  := derIntSmall(n)
		items = [][]byte{tag, nd, ed, td, nn}
		seq, err := DerSeqEnc(items...)
		if err != nil {
			return "", err
		}
		return PemWrap(lblCT, seq), nil
	}
	if algo == "hske-nla1" && nonce != nil {
		tag, _ := derIntSmall(1)
		nd, _  := derIntBig(nonce, nb)
		ed, _  := derIntBig(E, nb)
		nn, _  := derIntSmall(n)
		items = [][]byte{tag, nd, ed, nn}
	} else {
		tag, _ := derIntSmall(0)
		ed, _  := derIntBig(E, nb)
		nn, _  := derIntSmall(n)
		items = [][]byte{tag, ed, nn}
	}
	seq, err := DerSeqEnc(items...)
	if err != nil {
		return "", err
	}
	return PemWrap(lblCT, seq), nil
}

// encodeDuplexCT: HSKE-NL-V2-Duplex AEAD, format tag 3 (TODO #118):
// SEQ(3, nonce, ct_len, ct, tag, nbits) with variable-length ciphertext.
// v3 selects format tag 4 (HSKE-NL-V3-Duplex, TODO #255) over tag 3.
func encodeDuplexCT(nonce *big.Int, ct []byte, tag *big.Int, n int, v3 bool) (string, error) {
	nb := n / 8
	ctLen := len(ct)
	ctWidth := ctLen
	if ctWidth == 0 {
		ctWidth = 1
	}
	fmtTag := 3
	if v3 {
		fmtTag = 4
	}
	t3, _ := derIntSmall(fmtTag)
	nd, _ := derIntBig(nonce, nb)
	ld, _ := derIntSmall(ctLen)
	ed, _ := derIntBig(new(big.Int).SetBytes(ct), ctWidth)
	td, _ := derIntBig(tag, 32)
	nn, _ := derIntSmall(n)
	seq, err := DerSeqEnc(t3, nd, ld, ed, td, nn)
	if err != nil {
		return "", err
	}
	return PemWrap(lblCT, seq), nil
}

func encodeAsymCT(R, E *big.Int, n int) (string, error) {
	nb := n / 8
	rd, err := derIntBig(R, nb)
	if err != nil {
		return "", err
	}
	ed, err := derIntBig(E, nb)
	if err != nil {
		return "", err
	}
	nn, err := derIntSmall(n)
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(rd, ed, nn)
	if err != nil {
		return "", err
	}
	return PemWrap(lblCT, seq), nil
}

// ── Signature encoding helpers ────────────────────────────────────────────────

func encodeSchnorrSig(s, R, e *big.Int, n int) (string, error) {
	nb := n / 8
	sa, err := derIntBig(s, nb)
	if err != nil {
		return "", err
	}
	ra, err := derIntBig(R, nb)
	if err != nil {
		return "", err
	}
	ea, err := derIntBig(e, nb)
	if err != nil {
		return "", err
	}
	nn, err := derIntSmall(n)
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(sa, ra, ea, nn)
	if err != nil {
		return "", err
	}
	return PemWrap(lblSig, seq), nil
}

// ── HPKE-Stern-KEM (QC-MDPC Niederreiter) DER helpers ────────────────────────

func reverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[len(b)-1-i]
	}
	return out
}

// polyToDerInt returns the DER-INTEGER value for a little-endian poly: the
// poly's width-byte little-endian representation reinterpreted as big-endian.
func polyToDerInt(poly *big.Int, width int) *big.Int {
	be := make([]byte, width)
	poly.FillBytes(be) // big-endian
	return new(big.Int).SetBytes(reverseBytes(be))
}

// polyFromDerInt inverts polyToDerInt.
func polyFromDerInt(v *big.Int, width int) *big.Int {
	le := fitBytes(v.Bytes(), width, "QC-MDPC polynomial", "hpke-stern-kem") // little-endian view
	return new(big.Int).SetBytes(reverseBytes(le))
}

func supToDerInt(sup []int, d int) *big.Int {
	s := append([]int(nil), sup...)
	// insertion sort ascending (d is tiny)
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
	buf := make([]byte, d*2)
	for i, p := range s {
		buf[i*2] = byte(p >> 8)
		buf[i*2+1] = byte(p)
	}
	return new(big.Int).SetBytes(buf)
}

func supFromDerInt(v *big.Int, d int) []int {
	buf := fitBytes(v.Bytes(), d*2, "QC-MDPC support", "hpke-stern-kem")
	sup := make([]int, d)
	for i := 0; i < d; i++ {
		sup[i] = int(buf[i*2])<<8 | int(buf[i*2+1])
	}
	return sup
}

func encodeKemPriv(sup0, sup1 []int, h0, h1 *big.Int) (string, error) {
	rb, d := QcMdpcRBytes, QcMdpcD
	h0d, e1 := derIntBig(polyToDerInt(h0, rb), rb)
	h1d, e2 := derIntBig(polyToDerInt(h1, rb), rb)
	s0d, e3 := derIntBig(supToDerInt(sup0, d), d*2)
	s1d, e4 := derIntBig(supToDerInt(sup1, d), d*2)
	rd, e5 := derIntSmall(QcMdpcR)
	dd, e6 := derIntSmall(d)
	for _, e := range []error{e1, e2, e3, e4, e5, e6} {
		if e != nil {
			return "", e
		}
	}
	seq, err := DerSeqEnc(h0d, h1d, s0d, s1d, rd, dd)
	if err != nil {
		return "", err
	}
	return PemWrap(lblKemPriv, seq), nil
}

func decodeKemPriv(ints [][]byte) (sup0, sup1 []int, h0, h1 *big.Int) {
	rb := QcMdpcRBytes
	// d sizes supFromDerInt's buffer and indexes the support arrays; in the C
	// reader it sized a fixed stack buffer (TODO #239).
	d := bounded(wireInt(ints[5], "QC-MDPC row weight d", "pkey"), 1, QcMdpcD,
		"QC-MDPC row weight d", "pkey")
	h0 = polyFromDerInt(new(big.Int).SetBytes(ints[0]), rb)
	h1 = polyFromDerInt(new(big.Int).SetBytes(ints[1]), rb)
	sup0 = supFromDerInt(new(big.Int).SetBytes(ints[2]), d)
	sup1 = supFromDerInt(new(big.Int).SetBytes(ints[3]), d)
	return sup0, sup1, h0, h1
}

// HPKE-RNL-KEM (TODO #455).  Every field is one fixed-width DER INTEGER:
// (d, z), (seed_a, b packed 10 bits), (u, v packed 3 bits, E).  The generated
// field caps hold each to exactly its width before these run.
func rkemSeq(lbl string, parts [][]byte) (string, error) {
	items := make([][]byte, len(parts))
	for i, p := range parts {
		d, err := derIntBig(new(big.Int).SetBytes(p), len(p))
		if err != nil {
			return "", err
		}
		items[i] = d
	}
	seq, err := DerSeqEnc(items...)
	if err != nil {
		return "", err
	}
	return PemWrap(lbl, seq), nil
}

func encodeRkemPriv(sk []byte) (string, error) {
	return rkemSeq(lblRkemPriv, [][]byte{sk[:32], sk[32:]})
}

func encodeRkemPub(pk []byte) (string, error) {
	return rkemSeq(lblRkemPub, [][]byte{pk[:RnlKemSeedBytes], pk[RnlKemSeedBytes:]})
}

func encodeRkemCT(ct []byte, E *big.Int) (string, error) {
	return rkemSeq(lblRkemCT, [][]byte{ct[:RnlKemUBytes], ct[RnlKemUBytes:], E.FillBytes(make([]byte, 32))})
}

func decodeRkemPriv(ints [][]byte) []byte {
	return append(fitBytes(ints[0], 32, "d", "pem"), fitBytes(ints[1], 32, "z", "pem")...)
}

func decodeRkemPub(ints [][]byte) []byte {
	return append(fitBytes(ints[0], RnlKemSeedBytes, "seed_a", "pem"),
		fitBytes(ints[1], RnlKemUBytes, "b", "pem")...)
}

func encodeKemPub(hPub *big.Int) (string, error) {
	rb := QcMdpcRBytes
	hd, e1 := derIntBig(polyToDerInt(hPub, rb), rb)
	rd, e2 := derIntSmall(QcMdpcR)
	if e1 != nil {
		return "", e1
	}
	if e2 != nil {
		return "", e2
	}
	seq, err := DerSeqEnc(hd, rd)
	if err != nil {
		return "", err
	}
	return PemWrap(lblKemPub, seq), nil
}

func decodeKemPub(ints [][]byte) *big.Int {
	// TODO #371: the declared r must be the one this CLI runs (it was ignored).
	if len(ints) > 1 {
		bounded(wireInt(ints[1], "QC-MDPC r", "QC-MDPC public key"), QcMdpcR, QcMdpcR,
			"QC-MDPC r", "QC-MDPC public key")
	}
	return polyFromDerInt(new(big.Int).SetBytes(ints[0]), QcMdpcRBytes)
}

// encodeKemCT writes SEQUENCE(syn, E, c1, r); c1 since TODO #447.
func encodeKemCT(syn *big.Int, c1 []byte, E *big.Int) (string, error) {
	rb := QcMdpcRBytes
	sd, e1 := derIntBig(polyToDerInt(syn, rb), rb)
	ed, e2 := derIntBig(E, 32)
	cd, e4 := DerIntEnc(c1)
	rd, e3 := derIntSmall(QcMdpcR)
	for _, e := range []error{e1, e2, e3, e4} {
		if e != nil {
			return "", e
		}
	}
	seq, err := DerSeqEnc(sd, ed, cd, rd)
	if err != nil {
		return "", err
	}
	return PemWrap(lblCT, seq), nil
}

func decodeKemCT(ints [][]byte) (syn, E *big.Int, c1 []byte) {
	if len(ints) != 4 {
		fmt.Fprintf(os.Stderr, "malformed PEM '%s': %d DER items, expected 4\n", lblCT, len(ints))
		hkxExit(1)
	}
	bounded(wireInt(ints[3], "QC-MDPC r", "QC-MDPC ciphertext"), QcMdpcR, QcMdpcR,   // TODO #371
		"QC-MDPC r", "QC-MDPC ciphertext")
	syn = polyFromDerInt(new(big.Int).SetBytes(ints[0]), QcMdpcRBytes)
	E = new(big.Int).SetBytes(ints[1])
	c1 = padLeftN(ints[2], QcMdpcMBytes)
	return syn, E, c1
}

// packSternSig serialises a *SternSig to the HERRADURA SIGNATURE PEM format,
// matching Python's _pack_stern_sig and C's pack_stern_sig exactly.
func packSternSig(sig *SternSig, n int) (string, error) {
	return packSternSigLabel(sig, n, lblSig)
}

// packSternSigLabel is packSternSig with a caller-supplied PEM label — used
// to reuse the HERRADURA SIGNATURE wire layout under the
// HERRADURA HCRED CREDENTIAL label.
func packSternSigLabel(sig *SternSig, n int, label string) (string, error) {
	rounds := len(sig.Rounds)
	nb := n / 8

	// Commits: c0||c1||c2 per round, each nb bytes big-endian
	commitsBuf := make([]byte, 3*rounds*nb)
	for i, r := range sig.Rounds {
		off := i * 3 * nb
		fillBA(commitsBuf[off : off+nb], r.C0)
		fillBA(commitsBuf[off+nb : off+2*nb], r.C1)
		fillBA(commitsBuf[off+2*nb : off+3*nb], r.C2)
	}

	// Challenges: 2 bits per round, packed LSB-first within each byte
	chalNb := (rounds + 3) / 4
	chalBytes := make([]byte, chalNb)
	for i, r := range sig.Rounds {
		chalBytes[i/4] |= byte((r.B & 3) << ((i % 4) * 2))
	}

	// Responses: respA||respB per round, each nb bytes big-endian
	respBuf := make([]byte, 2*rounds*nb)
	for i, r := range sig.Rounds {
		off := i * 2 * nb
		fillBA(respBuf[off : off+nb], r.RespA)
		fillBA(respBuf[off+nb : off+2*nb], r.RespB)
	}

	nDer, err := derIntSmall(n)
	if err != nil {
		return "", err
	}
	rDer, err := derIntSmall(rounds)
	if err != nil {
		return "", err
	}
	gDer, err := derIntSmall(int(sig.Grind)) // TODO #500
	if err != nil {
		return "", err
	}
	cDer, err := derIntBig(new(big.Int).SetBytes(commitsBuf), len(commitsBuf))
	if err != nil {
		return "", err
	}
	chDer, err := derIntBig(new(big.Int).SetBytes(chalBytes), chalNb)
	if err != nil {
		return "", err
	}
	resDer, err := derIntBig(new(big.Int).SetBytes(respBuf), len(respBuf))
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(nDer, rDer, gDer, cDer, chDer, resDer)
	if err != nil {
		return "", err
	}
	return PemWrap(label, seq), nil
}

// packSternLSig is packSternSigLabel for the long form (TODO #382): the same
// SEQ(n, rounds, grind, commitments, challenges, responses), commitments 32 bytes.
func packSternLSig(sig *SternLSig, n int, label string) (string, error) {
	rounds := len(sig.Rounds)
	var cBuf, rBuf []byte
	chal := make([]byte, (rounds+3)/4)
	for i, r := range sig.Rounds {
		cBuf = append(append(append(cBuf, r.C0.Bytes()...), r.C1.Bytes()...), r.C2.Bytes()...)
		chal[i/4] |= byte((r.B & 3) << ((i % 4) * 2))
		rBuf = append(append(rBuf, r.RespA...), r.RespB...)
	}
	nDer, err := derIntSmall(n)
	if err != nil {
		return "", err
	}
	rDer, err := derIntSmall(rounds)
	if err != nil {
		return "", err
	}
	gDer, err := derIntSmall(int(sig.Grind)) // TODO #500
	if err != nil {
		return "", err
	}
	cDer, err := derIntBig(new(big.Int).SetBytes(cBuf), len(cBuf))
	if err != nil {
		return "", err
	}
	chDer, err := derIntBig(new(big.Int).SetBytes(chal), len(chal))
	if err != nil {
		return "", err
	}
	resDer, err := derIntBig(new(big.Int).SetBytes(rBuf), len(rBuf))
	if err != nil {
		return "", err
	}
	seq, err := DerSeqEnc(nDer, rDer, gDer, cDer, chDer, resDer)
	if err != nil {
		return "", err
	}
	return PemWrap(label, seq), nil
}

// sternPreGrindRefuse names and refuses a Stern-F signature, ring signature or
// HCRED credential from before v26.0.0: one DER item fewer, no grinding
// counter (TODO #500).
func sternPreGrindRefuse(cmd, what string) {
	fmt.Fprintf(os.Stderr, "%s: this %s was made before v26.0.0 and has no grinding counter "+
		"(TODO #500); re-sign it with this release\n", cmd, what)
	hkxExit(1)
}

// sternWireGrind reads item i as the 32-bit grinding counter.
func sternWireGrind(raw []byte) uint32 {
	return uint32(new(big.Int).SetBytes(fitBytes(raw, 4, "grinding counter", "verify")).Uint64())
}

// unpackSternSigAny decodes either form: the long form's (TODO #382) in the
// second result.  cmd and what name a pre-grinding (5-item) artifact.
func unpackSternSigAny(ints [][]byte, cmd, what string) (*SternSig, *SternLSig, int, error) {
	if len(ints) == 5 {
		sternPreGrindRefuse(cmd, what)
	}
	if len(ints) != 6 {
		return nil, nil, 0, checkDerItemsExact(lblSig, ints, 6)
	}
	n := boundedSternN(wireInt(ints[0], "n", "verify"), "verify")
	if !SternIsLong(n) {
		sig, n2, err := unpackSternSig(ints)
		return sig, nil, n2, err
	}
	rounds := bounded(wireInt(ints[1], "round count", "verify"), 1, SdfMaxRounds,
		"round count", "verify")
	nb := n / 8
	cRaw := make([]byte, 3*rounds*32)
	new(big.Int).SetBytes(ints[3]).FillBytes(cRaw)
	chRaw := make([]byte, (rounds+3)/4)
	new(big.Int).SetBytes(ints[4]).FillBytes(chRaw)
	rRaw := make([]byte, 2*rounds*nb)
	new(big.Int).SetBytes(ints[5]).FillBytes(rRaw)
	sig := &SternLSig{Rounds: make([]SternLRound, rounds), Grind: sternWireGrind(ints[2])}
	for i := range sig.Rounds {
		c := cRaw[i*96:]
		sig.Rounds[i].C0 = NewFromBytes(c[0:32], 0, 256)
		sig.Rounds[i].C1 = NewFromBytes(c[32:64], 0, 256)
		sig.Rounds[i].C2 = NewFromBytes(c[64:96], 0, 256)
		sig.Rounds[i].B = int((chRaw[i/4] >> ((i % 4) * 2)) & 3)
		sig.Rounds[i].RespA = rRaw[i*2*nb : i*2*nb+nb]
		sig.Rounds[i].RespB = rRaw[i*2*nb+nb : (i+1)*2*nb]
	}
	return nil, sig, n, nil
}

// unpackSternSig deserialises a *SternSig from DER-parsed integer fields.
func unpackSternSig(ints [][]byte) (*SternSig, int, error) {
	if len(ints) != 6 {
		return nil, 0, checkDerItemsExact(lblSig, ints, 6)
	}
	n := boundedN(wireInt(ints[0], "n", "verify"), "verify")
	rounds := bounded(wireInt(ints[1], "round count", "verify"), 1, SdfMaxRounds,
		"round count", "verify")
	nb := n / 8

	padLeft := func(raw []byte, want int) []byte {
		if len(raw) >= want {
			return raw[len(raw)-want:]
		}
		out := make([]byte, want)
		copy(out[want-len(raw):], raw)
		return out
	}

	commitsRaw := padLeft(ints[3], 3*rounds*nb)
	chalRaw    := padLeft(ints[4], (rounds+3)/4)
	respRaw    := padLeft(ints[5], 2*rounds*nb)

	sig := &SternSig{Rounds: make([]SternRound, rounds), Grind: sternWireGrind(ints[2])}
	for i := range sig.Rounds {
		off := i * 3 * nb
		sig.Rounds[i].C0 = NewBitArray(n, new(big.Int).SetBytes(commitsRaw[off:off+nb]))
		sig.Rounds[i].C1 = NewBitArray(n, new(big.Int).SetBytes(commitsRaw[off+nb:off+2*nb]))
		sig.Rounds[i].C2 = NewBitArray(n, new(big.Int).SetBytes(commitsRaw[off+2*nb:off+3*nb]))
		sig.Rounds[i].B  = int((chalRaw[i/4] >> ((i % 4) * 2)) & 3)
		off2 := i * 2 * nb
		sig.Rounds[i].RespA = NewBitArray(n, new(big.Int).SetBytes(respRaw[off2:off2+nb]))
		sig.Rounds[i].RespB = NewBitArray(n, new(big.Int).SetBytes(respRaw[off2+nb:off2+2*nb]))
	}
	return sig, n, nil
}

// HSKE-NL-A1's plain mode ran at any width but 256 only by accident until TODO
// #314: below 256 the four ports produced four different keystreams, so #313
// refused every width but 256 in all four CLIs.  Pass 6 RELAXED that refusal —
// C, Go, Python and Java now agree octet for octet at 32, 64, 128 and 256 —
// and what is left is the width's own validity (BITARRAY.md §2) plus the rule
// that a width is never coerced (§3).  The refusal is not merely deleted: a
// width that is not a legal BitArray width was never representable, and a
// ciphertext whose declared width disagrees with the key is a MIXED WIDTH,
// which §3 makes an error rather than something to resolve by preferring one
// of the two — and preferring one is exactly what this CLI used to do, since
// dec built the key at the CIPHERTEXT's width.  See MIGRATING.md §23.
const (
	nla1MinWidth = 16
	nla1MaxWidth = BAMaxBits
)

// sym256OK exits unless n is 256 (TODO #356).  hske, hske-nla2, hske-nla3, twk
// and twk agree across the four CLIs at 256 bits only: below it C zero-extended
// the key while Go and Python ran at its width, and NL-FSCX v2's inverse
// M^(n/2 - 1) is M^-1 only at powers of two.  MIGRATING.md §27.
func sym256OK(n int, ctx, what string) {
	if n != 256 {
		fmt.Fprintf(os.Stderr, "%s: requires a 256-bit %s; got %d-bit\n", ctx, what, n)
		hkxExit(1)
	}
}

// nla1WidthOK exits unless n is a legal BitArray width.  what names the carrier.
func nla1WidthOK(n int, ctx, what string) {
	if n%8 != 0 || n < nla1MinWidth || n > nla1MaxWidth {
		fmt.Fprintf(os.Stderr,
			"%s: hske-nla1 %s width must be a multiple of 8 between %d and %d; "+
				"got %d-bit (BITARRAY.md §2)\n", ctx, what, nla1MinWidth, nla1MaxWidth, n)
		hkxExit(1)
	}
}

// nla1SameWidth exits unless the ciphertext's declared width matches the key's.
func nla1SameWidth(keyN, ctN int, ctx string) {
	if keyN != ctN {
		fmt.Fprintf(os.Stderr,
			"%s: hske-nla1 ciphertext declares %d-bit, key is %d-bit "+
				"(BITARRAY.md §3: a mixed width is never coerced)\n", ctx, ctN, keyN)
		hkxExit(1)
	}
}

// msgPad returns inBytes truncated/zero-padded to exactly nbytes.
// aeadFlagsOK refuses --aead / --ad on an --algo that would ignore them
// (TODO #378).  --aead means something only to hske-nla1 and hske-nla3 (TODO
// #430), --ad only to those and hske-duplex, hske-duplex3; anywhere else the
// flag was dropped without a word.  Presence is what counts: `--ad ''` is a
// flag given.
func aeadAlgo(algo string) bool { return algo == "hske-nla1" || algo == "hske-nla3" }

func aeadFlagsOK(cmd, algo string, adSet, aeadSet bool) {
	if aeadSet && !aeadAlgo(algo) {
		fmt.Fprintf(os.Stderr, "%s: --aead is only for --algo hske-nla1 or hske-nla3, not '%s'\n", cmd, algo)
		hkxExit(1)
	}
	if adSet && algo != "hske-duplex" && algo != "hske-duplex3" && !aeadAlgo(algo) {
		fmt.Fprintf(os.Stderr, "%s: --ad is only for --algo hske-duplex, hske-duplex3, "+
			"hske-nla1 or hske-nla3, not '%s'\n", cmd, algo)
		hkxExit(1)
	}
}

// oneBlockOK refuses input longer than the one block a single-block --algo
// encrypts (TODO #378); it used to be cut to its first block with exit 0.
func oneBlockOK(algo string, inLen, nbytes int) {
	if inLen > nbytes {
		hint := "for longer input, encrypt a session key with it and the message with encfile --algo hske-nla1"
		if strings.HasPrefix(algo, "hske") {
			hint = "use encfile --algo hske-nla1 for longer input"
		}
		fmt.Fprintf(os.Stderr, "enc: --algo %s encrypts one %d-byte block; --in is %d bytes (%s)\n",
			algo, nbytes, inLen, hint)
		hkxExit(1)
	}
}

func msgPad(inBytes []byte, nbytes int) []byte {
	out := make([]byte, nbytes)
	copy(out, inBytes)
	return out
}

// ── ZKP raw-binary PEM helpers ────────────────────────────────────────────────

func peekPEMLabel(path string) (string, error) {
	data, err := readFile(path)
	if err != nil {
		return "", err
	}
	label, _, err := PemUnwrap(string(data))
	return label, err
}

func readRawPEM(path, expectLabel string) ([]byte, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	label, body, err := PemUnwrap(string(data))
	if err != nil {
		return nil, err
	}
	if label != expectLabel {
		// Naming the envelope is the point of failing closed: "expected X, got
		// Y" sends the reader looking for the wrong problem (TODO #268).
		if label == lblEncPriv && expectLabel != lblEncPriv {
			return nil, fmt.Errorf("%s is a passphrase-encrypted private key; decrypt it "+
				"first with `pkey --decrypt --passphrase ... --in %s --out plain.pem`", path, path)
		}
		return nil, fmt.Errorf("expected PEM label %q, got %q", expectLabel, label)
	}
	return body, nil
}

// encodeZkpRnlProof serializes a ZKP-RNL proof to raw binary PEM.
// Wire: 4B n | n×4B w (s32-be) | n×4B c (u32-be) | n×4B z (s32-be)
func encodeZkpRnlProof(w, c, z []int, n int) string {
	buf := make([]byte, 4+n*12)
	binary.BigEndian.PutUint32(buf[0:], uint32(n))
	for i := 0; i < n; i++ {
		binary.BigEndian.PutUint32(buf[4+i*4:], uint32(int32(w[i])))
	}
	for i := 0; i < n; i++ {
		binary.BigEndian.PutUint32(buf[4+n*4+i*4:], uint32(c[i]))
	}
	for i := 0; i < n; i++ {
		binary.BigEndian.PutUint32(buf[4+n*8+i*4:], uint32(int32(z[i])))
	}
	return PemWrap(lblZkpRnlProof, buf)
}

func decodeZkpRnlProof(body []byte) (w, c, z []int, n int, err error) {
	if len(body) < 4 {
		return nil, nil, nil, 0, fmt.Errorf("ZKP-RNL proof too short")
	}
	n = int(binary.BigEndian.Uint32(body[0:4]))
	if n <= 0 || n > RnlN {
		return nil, nil, nil, 0, fmt.Errorf("ZKP-RNL proof: n out of range (%d)", n)
	}
	if len(body) < 4+n*12 {
		return nil, nil, nil, 0, fmt.Errorf("ZKP-RNL proof truncated (n=%d)", n)
	}
	w = make([]int, n)
	c = make([]int, n)
	z = make([]int, n)
	for i := 0; i < n; i++ {
		w[i] = int(int32(binary.BigEndian.Uint32(body[4+i*4:])))
	}
	for i := 0; i < n; i++ {
		c[i] = int(binary.BigEndian.Uint32(body[4+n*4+i*4:]))
	}
	for i := 0; i < n; i++ {
		z[i] = int(int32(binary.BigEndian.Uint32(body[4+n*8+i*4:])))
	}
	err = rawEnd(lblZkpRnlProof, body, 4+n*12)
	return
}

// encodeZkpNlPriv: Wire: 4B n | nb A | nb B | nb y
func encodeZkpNlPriv(A, B, y uint64, n int) string {
	nb := (n + 7) / 8
	buf := make([]byte, 4+3*nb)
	binary.BigEndian.PutUint32(buf[0:], uint32(n))
	for i := nb - 1; i >= 0; i-- {
		buf[4+i] = byte(A); A >>= 8
	}
	for i := nb - 1; i >= 0; i-- {
		buf[4+nb+i] = byte(B); B >>= 8
	}
	for i := nb - 1; i >= 0; i-- {
		buf[4+2*nb+i] = byte(y); y >>= 8
	}
	return PemWrap(lblZkpNlPriv, buf)
}

func decodeZkpNlPriv(body []byte) (A, B, y uint64, n int, err error) {
	if len(body) < 4 {
		return 0, 0, 0, 0, fmt.Errorf("ZKP-NL privkey too short")
	}
	n = int(binary.BigEndian.Uint32(body[0:4]))
	if n <= 0 || n > ZkpNlMaxN {
		return 0, 0, 0, 0, fmt.Errorf("ZKP-NL privkey: n out of range (%d)", n)
	}
	nb := (n + 7) / 8
	if len(body) < 4+3*nb {
		return 0, 0, 0, 0, fmt.Errorf("ZKP-NL privkey truncated")
	}
	for i := 0; i < nb; i++ {
		A = (A << 8) | uint64(body[4+i])
	}
	for i := 0; i < nb; i++ {
		B = (B << 8) | uint64(body[4+nb+i])
	}
	for i := 0; i < nb; i++ {
		y = (y << 8) | uint64(body[4+2*nb+i])
	}
	if err = rawEnd(lblZkpNlPriv, body, 4+3*nb); err != nil {
		return
	}
	for i, f := range []string{"A", "B", "y"} { // TODO #408
		if err = rawBits(lblZkpNlPriv, -1, f, body[4+i*nb:], n); err != nil {
			return
		}
	}
	return
}

// encodeZkpNlPub: Wire: 4B n | nb B | nb y
func encodeZkpNlPub(B, y uint64, n int) string {
	nb := (n + 7) / 8
	buf := make([]byte, 4+2*nb)
	binary.BigEndian.PutUint32(buf[0:], uint32(n))
	for i := nb - 1; i >= 0; i-- {
		buf[4+i] = byte(B); B >>= 8
	}
	for i := nb - 1; i >= 0; i-- {
		buf[4+nb+i] = byte(y); y >>= 8
	}
	return PemWrap(lblZkpNlPub, buf)
}

func decodeZkpNlPub(body []byte) (B, y uint64, n int, err error) {
	if len(body) < 4 {
		return 0, 0, 0, fmt.Errorf("ZKP-NL pubkey too short")
	}
	n = int(binary.BigEndian.Uint32(body[0:4]))
	if n <= 0 || n > ZkpNlMaxN {
		return 0, 0, 0, fmt.Errorf("ZKP-NL pubkey: n out of range (%d)", n)
	}
	nb := (n + 7) / 8
	if len(body) < 4+2*nb {
		return 0, 0, 0, fmt.Errorf("ZKP-NL pubkey truncated")
	}
	for i := 0; i < nb; i++ {
		B = (B << 8) | uint64(body[4+i])
	}
	for i := 0; i < nb; i++ {
		y = (y << 8) | uint64(body[4+nb+i])
	}
	if err = rawEnd(lblZkpNlPub, body, 4+2*nb); err != nil {
		return
	}
	for i, f := range []string{"B", "y"} { // TODO #408
		if err = rawBits(lblZkpNlPub, -1, f, body[4+i*nb:], n); err != nil {
			return
		}
	}
	return
}

// encodeZkpNlProof: Wire: 4B n | 4B rounds | R×(96B coms | 1B e | 2B l1 | v1 | 2B l2 | v2)
func encodeZkpNlProof(proof []ZkpNlRound, n int) string {
	R := len(proof)
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf[0:], uint32(n))
	binary.BigEndian.PutUint32(buf[4:], uint32(R))
	for _, r := range proof {
		buf = append(buf, r.Com0[:]...)
		buf = append(buf, r.Com1[:]...)
		buf = append(buf, r.Com2[:]...)
		buf = append(buf, byte(r.E))
		l1 := len(r.ViewP1)
		buf = append(buf, byte(l1>>8), byte(l1))
		buf = append(buf, r.ViewP1...)
		l2 := len(r.ViewP2)
		buf = append(buf, byte(l2>>8), byte(l2))
		buf = append(buf, r.ViewP2...)
	}
	return PemWrap(lblZkpNlProof, buf)
}

func decodeZkpNlProof(body []byte) (proof []ZkpNlRound, n int, err error) {
	if len(body) < 8 {
		return nil, 0, fmt.Errorf("ZKP-NL proof too short")
	}
	n = int(binary.BigEndian.Uint32(body[0:4]))
	R := int(binary.BigEndian.Uint32(body[4:8]))
	// Both header fields size an allocation, so bound them before allocating.
	// A zero round count is the dangerous one: the verifier's per-round loop
	// then runs zero times and reports success (TODO #275).
	if n <= 0 || n > ZkpNlMaxN {
		return nil, 0, fmt.Errorf("ZKP-NL proof: n out of range (%d)", n)
	}
	if R <= 0 || R > ZkpNlMaxRounds {
		return nil, 0, fmt.Errorf("ZKP-NL proof: rounds out of range (%d)", R)
	}
	off := 8
	proof = make([]ZkpNlRound, R)
	nb := (n + 7) / 8
	viewNeed := 2*nb + 32 + n - 1 // the view zkpNlVerify reads (n >= 1)
	for j := 0; j < R; j++ {
		// 96B commitments + 1B e + 2B len_p1 = 99, not 97: the length field
		// itself has to be in range before it can be read.
		if off+99 > len(body) {
			return nil, 0, fmt.Errorf("ZKP-NL proof round %d truncated", j)
		}
		copy(proof[j].Com0[:], body[off:off+32]); off += 32
		copy(proof[j].Com1[:], body[off:off+32]); off += 32
		copy(proof[j].Com2[:], body[off:off+32]); off += 32
		proof[j].E = int(body[off]); off++
		l1 := int(body[off])<<8 | int(body[off+1]); off += 2
		if l1 != viewNeed {
			return nil, 0, rawLen(lblZkpNlProof, j, "view_p1", l1, n, viewNeed)
		}
		if l1 > len(body)-off {
			return nil, 0, fmt.Errorf("ZKP-NL proof round %d view1 truncated", j)
		}
		if e := rawBits(lblZkpNlProof, j, "view_p1 share", body[off:], n); e != nil {
			return nil, 0, e
		}
		if e := rawBits(lblZkpNlProof, j, "view_p1 out", body[off+nb+32:], n); e != nil {
			return nil, 0, e
		}
		proof[j].ViewP1 = body[off : off+l1]; off += l1
		if off+2 > len(body) {
			return nil, 0, fmt.Errorf("ZKP-NL proof round %d view2 truncated", j)
		}
		l2 := int(body[off])<<8 | int(body[off+1]); off += 2
		if l2 != viewNeed {
			return nil, 0, rawLen(lblZkpNlProof, j, "view_p2", l2, n, viewNeed)
		}
		if l2 > len(body)-off {
			return nil, 0, fmt.Errorf("ZKP-NL proof round %d view2 truncated", j)
		}
		if e := rawBits(lblZkpNlProof, j, "view_p2 share", body[off:], n); e != nil {
			return nil, 0, e
		}
		if e := rawBits(lblZkpNlProof, j, "view_p2 out", body[off+nb+32:], n); e != nil {
			return nil, 0, e
		}
		proof[j].ViewP2 = body[off : off+l2]; off += l2
	}
	err = rawEnd(lblZkpNlProof, body, off)
	return
}

// encodeZkpNlPpProof: Wire format:
// 4B n | 4B rounds | per-round:
//   32B com_e | 1B e | nb B out_e | 16B seed_p1 | 16B seed_p2
//   | 1B gates_len | gates_p2 | 1B has_share2 | [nb B share2 if has_share2]
func encodeZkpNlPpProof(proof []ZkpNlPpRound, n int) string {
	R := len(proof)
	nb := (n + 7) / 8
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf[0:], uint32(n))
	binary.BigEndian.PutUint32(buf[4:], uint32(R))
	for _, r := range proof {
		buf = append(buf, r.ComE[:]...)
		buf = append(buf, byte(r.E))
		buf = append(buf, r.OutE...)
		buf = append(buf, r.SeedP1[:]...)
		buf = append(buf, r.SeedP2[:]...)
		buf = append(buf, byte(len(r.GatesP2)))
		buf = append(buf, r.GatesP2...)
		if r.Share2 != nil {
			buf = append(buf, 1)
			buf = append(buf, r.Share2...)
		} else {
			buf = append(buf, 0)
		}
	}
	_ = nb
	return PemWrap(lblZkpNlPpSig, buf)
}

func decodeZkpNlPpProof(body []byte) (proof []ZkpNlPpRound, n int, err error) {
	if len(body) < 8 {
		return nil, 0, fmt.Errorf("ZKP-NL-PP proof too short")
	}
	n = int(binary.BigEndian.Uint32(body[0:4]))
	R := int(binary.BigEndian.Uint32(body[4:8]))
	// Same two sizing fields, same reasons, as decodeZkpNlProof (TODO #275).
	if n <= 0 || n > ZkpNlMaxN {
		return nil, 0, fmt.Errorf("ZKP-NL-PP proof: n out of range (%d)", n)
	}
	if R <= 0 || R > ZkpNlMaxRounds {
		return nil, 0, fmt.Errorf("ZKP-NL-PP proof: rounds out of range (%d)", R)
	}
	nb := (n + 7) / 8
	gatesNeed := 1 // the gate bytes zkpNlPpVerify reads for n (TODO #407)
	if n > 1 {
		gatesNeed = (n - 1 + 7) / 8
	}
	off := 8
	proof = make([]ZkpNlPpRound, R)
	for j := 0; j < R; j++ {
		minLen := 32 + 1 + nb + 16 + 16
		if off+minLen > len(body) {
			return nil, 0, fmt.Errorf("ZKP-NL-PP proof round %d truncated", j)
		}
		copy(proof[j].ComE[:], body[off:off+32]); off += 32
		proof[j].E = int(body[off]); off++
		if e := rawBits(lblZkpNlPpSig, j, "out_e", body[off:], n); e != nil {
			return nil, 0, e
		}
		proof[j].OutE = make([]byte, nb)
		copy(proof[j].OutE, body[off:off+nb]); off += nb
		copy(proof[j].SeedP1[:], body[off:off+16]); off += 16
		copy(proof[j].SeedP2[:], body[off:off+16]); off += 16
		if off >= len(body) {
			return nil, 0, fmt.Errorf("ZKP-NL-PP proof round %d truncated (gates_len)", j)
		}
		gl := int(body[off]); off++
		if gl != gatesNeed {
			return nil, 0, rawLen(lblZkpNlPpSig, j, "gates_p2", gl, n, gatesNeed)
		}
		if off+gl+1 > len(body) {
			return nil, 0, fmt.Errorf("ZKP-NL-PP proof round %d truncated (gates)", j)
		}
		proof[j].GatesP2 = make([]byte, gl)
		copy(proof[j].GatesP2, body[off:off+gl]); off += gl
		hasShare2 := int(body[off]); off++
		// TODO #408: the writer sends share2 exactly when e != 2.
		needS2 := 0
		if proof[j].E != 2 {
			needS2 = 1
		}
		if hasShare2 != needS2 {
			return nil, 0, fmt.Errorf("malformed PEM '%s': round %d has_share2 is %d, e=%d needs %d",
				lblZkpNlPpSig, j, hasShare2, proof[j].E, needS2)
		}
		if hasShare2 != 0 {
			if off+nb > len(body) {
				return nil, 0, fmt.Errorf("ZKP-NL-PP proof round %d truncated (share2)", j)
			}
			if e := rawBits(lblZkpNlPpSig, j, "share2", body[off:], n); e != nil {
				return nil, 0, e
			}
			proof[j].Share2 = make([]byte, nb)
			copy(proof[j].Share2, body[off:off+nb]); off += nb
		}
	}
	err = rawEnd(lblZkpNlPpSig, body, off)
	return
}

// ── HCRED raw-binary PEM helpers ─────────────────────────────────────────────
//
// Wire formats (raw binary, no DER) — must match Python's codec.py
// (_hcred_ser3/_hcred_ser2/encode_hcred_*) and C's hcred_ser/pack helpers
// exactly:
//   HCRED PRIVATE KEY:
//     4B n | n×3B s_poly (Z_q) | n×2B C_poly (Z_p) | n×3B m_poly (Z_q)
//     | (n/8)B seed_H (big-endian) | ceil(rows/8)B syndr (little-endian)
//   HCRED PUBLIC KEY:
//     4B n | n×2B C_poly (Z_p) | n×3B m_poly (Z_q)
//     | (n/8)B seed_H (big-endian) | ceil(rows/8)B syndr (little-endian)
//   HCRED CREDENTIAL: same binary layout as HERRADURA SIGNATURE (Stern-F sig)
//   HCRED PROOF:
//     4B n | 4B W | 4B rounds | per round:
//       96B coms (3×32B) | outs_bytes | 32B seed_c | 32B seed_c1
//       | n×3B a1 | n×3B b1 | nb×3B g1 | nd×3B h1
//       | 1B has_aux | if has_aux: n×3B aux_s | nb×3B aux_B | nd×3B aux_D

const (
	hcredSignRounds = 206 // Stern-F rounds for issuer credential: 128 bits with the 8-bit grinding (TODO #500)
	hcredCliRounds  = 219 // ZKBoo rounds for presentation proof (prod soundness)
)

// hcredSer3 serialises a Z_q (mod 65537) vector at 3 bytes/coeff, big-endian.
func hcredSer3(vec []int) []byte {
	out := make([]byte, 3*len(vec))
	for i, v := range vec {
		w := ((v % 65537) + 65537) % 65537
		out[3*i] = byte(w >> 16)
		out[3*i+1] = byte(w >> 8)
		out[3*i+2] = byte(w)
	}
	return out
}

func hcredDeser3(data []byte, off, count int) ([]int, int) {
	// off < 0 is the "already truncated" sentinel; it propagates through a
	// chain of these so one check after the chain suffices (TODO #275).
	if off < 0 || count < 0 || off+3*count > len(data) {
		return nil, -1
	}
	out := make([]int, count)
	for i := 0; i < count; i++ {
		out[i] = int(data[off])<<16 | int(data[off+1])<<8 | int(data[off+2])
		off += 3
	}
	return out, off
}

// hcredSer2 serialises a Z_p (mod 4096) vector at 2 bytes/coeff, big-endian.
func hcredSer2(vec []int) []byte {
	out := make([]byte, 2*len(vec))
	for i, v := range vec {
		w := ((v % 4096) + 4096) % 4096
		out[2*i] = byte(w >> 8)
		out[2*i+1] = byte(w)
	}
	return out
}

func hcredDeser2(data []byte, off, count int) ([]int, int) {
	// off < 0 is the "already truncated" sentinel; it propagates through a
	// chain of these so one check after the chain suffices (TODO #275).
	if off < 0 || count < 0 || off+2*count > len(data) {
		return nil, -1
	}
	out := make([]int, count)
	for i := 0; i < count; i++ {
		out[i] = int(data[off])<<8 | int(data[off+1])
		off += 2
	}
	return out, off
}

// hcredNbNd returns (nb, nd, rows) for HCRED at n bits.
func hcredNbNd(n int) (nb, nd, rows int) {
	rows, rowBits, _ := HcredParams(n)
	return rows * rowBits, n * HcredEpsBits, rows
}

func hcredOutsToBytes(outs *HcredOuts, n int) []byte {
	var buf []byte
	for j := 0; j < 3; j++ {
		buf = append(buf, hcredSer3(outs.Ter[j])...)
		buf = append(buf, hcredSer3(outs.Bit[j])...)
		buf = append(buf, hcredSer3(outs.Del[j])...)
		buf = append(buf, hcredSer3([]int{outs.Wsh[j]})...)
		buf = append(buf, hcredSer3(outs.S[j])...)
		buf = append(buf, hcredSer3(outs.Y[j])...)
		buf = append(buf, hcredSer3(outs.Rnd[j])...)
	}
	return buf
}

func hcredOutsFromBytes(data []byte, off, n int) (HcredOuts, int) {
	nb, nd, rows := hcredNbNd(n)
	var outs HcredOuts
	for j := 0; j < 3; j++ {
		outs.Ter[j], off = hcredDeser3(data, off, n)
		outs.Bit[j], off = hcredDeser3(data, off, nb)
		outs.Del[j], off = hcredDeser3(data, off, nd)
		var wv []int
		wv, off = hcredDeser3(data, off, 1)
		if off < 0 {
			return outs, -1 // truncated; the sentinel is checked by the caller
		}
		outs.Wsh[j] = wv[0]
		outs.S[j], off = hcredDeser3(data, off, rows)
		outs.Y[j], off = hcredDeser3(data, off, rows)
		outs.Rnd[j], off = hcredDeser3(data, off, n)
	}
	return outs, off
}

func encodeHcredPriv(sPoly, cPoly, mPoly []int, seedH *BitArray, syndr *big.Int, n int) string {
	seedNb := n / 8
	syndrNb := (n/2 + 7) / 8
	buf := make([]byte, 4)
	binary.BigEndian.PutUint32(buf[0:], uint32(n))
	buf = append(buf, hcredSer3(sPoly)...)
	buf = append(buf, hcredSer2(cPoly)...)
	buf = append(buf, hcredSer3(mPoly)...)
	seedBuf := make([]byte, seedNb)
	fillBA(seedBuf, seedH)
	buf = append(buf, seedBuf...)
	buf = append(buf, hcredLE(syndr, syndrNb)...)
	return PemWrap(lblHcredPriv, buf)
}

func decodeHcredPriv(body []byte) (sPoly, cPoly, mPoly []int, seedH *BitArray, syndr *big.Int, n int, err error) {
	if len(body) < 4 {
		return nil, nil, nil, nil, nil, 0, fmt.Errorf("HCRED private key too short")
	}
	n = int(binary.BigEndian.Uint32(body[0:4]))
	if n <= 0 || n > HcredMaxN {
		return nil, nil, nil, nil, nil, 0, fmt.Errorf("HCRED private key: n out of range (%d)", n)
	}
	// The layout is fixed, so the body length is EXACTLY what n implies.  A
	// ">=" test only catches an n too LARGE; an n too small parses a prefix
	// and succeeds, which is how a poked n=33 passed at n=256 (TODO #275).
	if e := rawEnd(lblHcredPriv, body, 4+8*n+n/8+(n/2+7)/8); e != nil { // TODO #372
		err = e
		return
	}
	if len(body) != 4+8*n+n/8+(n/2+7)/8 {
		return nil, nil, nil, nil, nil, 0, fmt.Errorf("HCRED private key: body length does not match n=%d", n)
	}
	off := 4
	for _, w := range []int{3, 2, 3} { // s, C, m (TODO #408)
		if off, err = hcredVals(lblHcredPriv, body, off, n, w); err != nil {
			return
		}
	}
	off = 4
	sPoly, off = hcredDeser3(body, off, n)
	cPoly, off = hcredDeser2(body, off, n)
	mPoly, off = hcredDeser3(body, off, n)
	seedNb := n / 8
	syndrNb := (n/2 + 7) / 8
	if off+seedNb+syndrNb > len(body) {
		return nil, nil, nil, nil, nil, 0, fmt.Errorf("HCRED private key truncated")
	}
	seedH = NewBitArray(n, new(big.Int).SetBytes(body[off:off+seedNb]))
	off += seedNb
	syndr = hcredFromLE(body[off:off+syndrNb])
	return
}

func encodeHcredPub(cPoly, mPoly []int, seedH *BitArray, syndr *big.Int, n int) string {
	seedNb := n / 8
	syndrNb := (n/2 + 7) / 8
	buf := make([]byte, 4)
	binary.BigEndian.PutUint32(buf[0:], uint32(n))
	buf = append(buf, hcredSer2(cPoly)...)
	buf = append(buf, hcredSer3(mPoly)...)
	seedBuf := make([]byte, seedNb)
	fillBA(seedBuf, seedH)
	buf = append(buf, seedBuf...)
	buf = append(buf, hcredLE(syndr, syndrNb)...)
	return PemWrap(lblHcredPub, buf)
}

func decodeHcredPub(body []byte) (cPoly, mPoly []int, seedH *BitArray, syndr *big.Int, n int, err error) {
	if len(body) < 4 {
		return nil, nil, nil, nil, 0, fmt.Errorf("HCRED public key too short")
	}
	n = int(binary.BigEndian.Uint32(body[0:4]))
	if n <= 0 || n > HcredMaxN {
		return nil, nil, nil, nil, 0, fmt.Errorf("HCRED public key: n out of range (%d)", n)
	}
	// The layout is fixed, so the body length is EXACTLY what n implies.  A
	// ">=" test only catches an n too LARGE; an n too small parses a prefix
	// and succeeds, which is how a poked n=33 passed at n=256 (TODO #275).
	if e := rawEnd(lblHcredPub, body, 4+5*n+n/8+(n/2+7)/8); e != nil { // TODO #372
		err = e
		return
	}
	if len(body) != 4+5*n+n/8+(n/2+7)/8 {
		return nil, nil, nil, nil, 0, fmt.Errorf("HCRED public key: body length does not match n=%d", n)
	}
	off := 4
	for _, w := range []int{2, 3} { // C, m (TODO #408)
		if off, err = hcredVals(lblHcredPub, body, off, n, w); err != nil {
			return
		}
	}
	off = 4
	cPoly, off = hcredDeser2(body, off, n)
	mPoly, off = hcredDeser3(body, off, n)
	seedNb := n / 8
	syndrNb := (n/2 + 7) / 8
	if off+seedNb+syndrNb > len(body) {
		return nil, nil, nil, nil, 0, fmt.Errorf("HCRED public key truncated")
	}
	seedH = NewBitArray(n, new(big.Int).SetBytes(body[off:off+seedNb]))
	off += seedNb
	syndr = hcredFromLE(body[off:off+syndrNb])
	return
}

// hcredLE encodes v as `nbytes` little-endian bytes (matches Python's/C's
// LSB-first syndrome byte layout).
func hcredLE(v *big.Int, nbytes int) []byte {
	be := v.FillBytes(make([]byte, nbytes))
	le := make([]byte, nbytes)
	for i := 0; i < nbytes; i++ {
		le[i] = be[nbytes-1-i]
	}
	return le
}

func hcredFromLE(le []byte) *big.Int {
	be := make([]byte, len(le))
	for i := range le {
		be[i] = le[len(le)-1-i]
	}
	return new(big.Int).SetBytes(be)
}

// loadHcredPubinfo loads (C, m, seed_H, syndr, n) from either an HCRED
// PUBLIC KEY or PRIVATE KEY PEM — mirrors Python's _load_hcred_pubkey and
// C's hcred_load_pubinfo.
func loadHcredPubinfo(path string) (cPoly, mPoly []int, seedH *BitArray, syndr *big.Int, n int, err error) {
	lbl, lerr := peekPEMLabel(path)
	if lerr != nil {
		return nil, nil, nil, nil, 0, lerr
	}
	if lbl == lblHcredPriv {
		body, rerr := readRawPEM(path, lblHcredPriv)
		if rerr != nil {
			return nil, nil, nil, nil, 0, rerr
		}
		_, cPoly, mPoly, seedH, syndr, n, err = decodeHcredPriv(body)
		return cPoly, mPoly, seedH, syndr, n, err
	}
	if lbl != lblHcredPub {
		return nil, nil, nil, nil, 0, fmt.Errorf("expected HCRED PUBLIC KEY (or PRIVATE KEY), got %q", lbl)
	}
	body, rerr := readRawPEM(path, lblHcredPub)
	if rerr != nil {
		return nil, nil, nil, nil, 0, rerr
	}
	return decodeHcredPub(body)
}

func encodeHcredProof(proof *HcredProof, n int) string {
	W := proof.W
	R := len(proof.Rounds)
	buf := make([]byte, 12)
	binary.BigEndian.PutUint32(buf[0:], uint32(n))
	binary.BigEndian.PutUint32(buf[4:], uint32(W))
	binary.BigEndian.PutUint32(buf[8:], uint32(R))
	for _, rd := range proof.Rounds {
		for _, c := range rd.Coms {
			buf = append(buf, c...)
		}
		buf = append(buf, hcredOutsToBytes(&rd.Outs, n)...)
		buf = append(buf, rd.SeedC...)
		buf = append(buf, rd.SeedC1...)
		buf = append(buf, hcredSer3(rd.A1)...)
		buf = append(buf, hcredSer3(rd.B1)...)
		buf = append(buf, hcredSer3(rd.G1)...)
		buf = append(buf, hcredSer3(rd.H1)...)
		if rd.AuxS != nil {
			buf = append(buf, 1)
			buf = append(buf, hcredSer3(rd.AuxS)...)
			buf = append(buf, hcredSer3(rd.AuxB)...)
			buf = append(buf, hcredSer3(rd.AuxD)...)
		} else {
			buf = append(buf, 0)
		}
	}
	return PemWrap(lblHcredProof, buf)
}

func decodeHcredProof(body []byte) (*HcredProof, int, error) {
	if len(body) < 12 {
		return nil, 0, fmt.Errorf("HCRED proof too short")
	}
	n := int(binary.BigEndian.Uint32(body[0:4]))
	W := int(binary.BigEndian.Uint32(body[4:8]))
	R := int(binary.BigEndian.Uint32(body[8:12]))
	// All three size allocations below; R == 0 additionally makes the
	// per-round verification loop vacuous, so it is a forgery (TODO #275).
	if n <= 0 || n > HcredMaxN {
		return nil, 0, fmt.Errorf("HCRED proof: n out of range (%d)", n)
	}
	if W <= 0 || W > HcredMaxN {
		return nil, 0, fmt.Errorf("HCRED proof: W out of range (%d)", W)
	}
	if R <= 0 || R > ZkpNlMaxRounds {
		return nil, 0, fmt.Errorf("HCRED proof: rounds out of range (%d)", R)
	}
	nb, nd, _ := hcredNbNd(n)
	off := 12
	proof := &HcredProof{W: W, Rounds: make([]HcredRound, R)}
	for j := 0; j < R; j++ {
		var rd HcredRound
		for k := 0; k < 3; k++ {
			if off+32 > len(body) {
				return nil, 0, fmt.Errorf("HCRED proof round %d truncated (coms)", j)
			}
			rd.Coms[k] = append([]byte(nil), body[off:off+32]...)
			off += 32
		}
		rd.Outs, off = hcredOutsFromBytes(body, off, n)
		if off < 0 {
			return nil, 0, fmt.Errorf("HCRED proof round %d truncated (outs)", j)
		}
		if off+64 > len(body) {
			return nil, 0, fmt.Errorf("HCRED proof round %d truncated (seeds)", j)
		}
		rd.SeedC = append([]byte(nil), body[off:off+32]...)
		off += 32
		rd.SeedC1 = append([]byte(nil), body[off:off+32]...)
		off += 32
		rd.A1, off = hcredDeser3(body, off, n)
		rd.B1, off = hcredDeser3(body, off, n)
		rd.G1, off = hcredDeser3(body, off, nb)
		rd.H1, off = hcredDeser3(body, off, nd)
		if off < 0 {
			return nil, 0, fmt.Errorf("HCRED proof round %d truncated (shares)", j)
		}
		if off >= len(body) {
			return nil, 0, fmt.Errorf("HCRED proof round %d truncated (has_aux)", j)
		}
		hasAux := body[off]
		off++
		if hasAux != 0 {
			rd.AuxS, off = hcredDeser3(body, off, n)
			rd.AuxB, off = hcredDeser3(body, off, nb)
			rd.AuxD, off = hcredDeser3(body, off, nd)
			if off < 0 {
				return nil, 0, fmt.Errorf("HCRED proof round %d truncated (aux)", j)
			}
		}
		proof.Rounds[j] = rd
	}
	if e := rawEnd(lblHcredProof, body, off); e != nil {
		return nil, 0, e
	}
	if e := hcredProofVals(body, n, R); e != nil { // TODO #408
		return nil, 0, e
	}
	return proof, n, nil
}

// ── cred-issue / cred-prove / cred-verify ────────────────────────────────────

func cmdCredIssue(args []string) {
	fs := flag.NewFlagSet("cred-issue", flag.ContinueOnError)
	in := fs.String("in", "", "User HCRED public (or private) key PEM")
	our := fs.String("our", "", "Issuer hpks-stern/hpke-stern private key PEM")
	out := fs.String("out", "-", "HCRED CREDENTIAL PEM output")
	roundsS := fs.String("rounds", "", "Stern-F rounds (1 to 4096; default: 206, 128-bit soundness with the 8-bit grinding, TODO #500)")
	parseArgs(fs, args)
	checkKeyLabels("cred-issue", fs) // TODO #366
	rounds := numFlag(fs, "rounds", roundsS, 1, SdfMaxRounds, hcredSignRounds) // TODO #380

	if *in == "" {
		fmt.Fprintln(os.Stderr, "cred-issue: --in (HCRED public/private key) required")
		hkxExit(1)
	}
	if *our == "" {
		fmt.Fprintln(os.Stderr, "cred-issue: --our (hpks-stern private key) required")
		hkxExit(1)
	}

	cPoly, mPoly, seedH, syndr, n, lerr := loadHcredPubinfo(*in)
	if lerr != nil {
		die("cred-issue", lerr)
	}

	label, ourInts, err := readPEMInts(*our)
	if err != nil {
		die("cred-issue", err)
	}
	if label != lblHpksSternPriv && label != lblHpkeSternPriv {
		fmt.Fprintf(os.Stderr, "cred-issue: --our must be an hpks-stern or hpke-stern private key, got %q\n", label)
		hkxExit(1)
	}
	issuerN := sternWireN(ourInts[2], "cred-issue")
	sternDemoWarning(issuerN)
	r := rounds
	if SternIsLong(issuerN) { // a long-form issuer key (TODO #382)
		lsig := HcredIssueL(mPoly, cPoly, seedH, syndr, n,
			sternLField(ourInts[0], issuerN, "e", "cred-issue"),
			sternLField(ourInts[1], issuerN, "seed", "cred-issue"), r)
		pem, perr := packSternLSig(lsig, issuerN, lblHcredCred)
		if perr != nil {
			die("cred-issue", perr)
		}
		if werr := writeString(*out, pem); werr != nil {
			die("cred-issue", werr)
		}
		return
	}
	issuerE := NewBitArray(issuerN, new(big.Int).SetBytes(ourInts[0]))
	issuerSeed := NewBitArray(issuerN, new(big.Int).SetBytes(ourInts[1]))

	sig := HcredIssue(mPoly, cPoly, seedH, syndr, n, issuerE, issuerSeed, r)
	pem, perr := packSternSigLabel(sig, issuerN, lblHcredCred)
	if perr != nil {
		die("cred-issue", perr)
	}
	if werr := writeString(*out, pem); werr != nil {
		die("cred-issue", werr)
	}
}

func cmdCredProve(args []string) {
	fs := flag.NewFlagSet("cred-prove", flag.ContinueOnError)
	in := fs.String("in", "", "User HCRED PRIVATE KEY PEM")
	out := fs.String("out", "-", "HCRED PROOF PEM output")
	msg := fs.String("msg", "", "Message to bind into the proof")
	roundsS := fs.String("rounds", "", "ZKBoo rounds (1 to 4096; default: 219 for 128-bit soundness)")
	parseArgs(fs, args)
	checkKeyLabels("cred-prove", fs) // TODO #366
	rounds := numFlag(fs, "rounds", roundsS, 1, SdfMaxRounds, 0) // TODO #380; 0 = default

	if *in == "" {
		fmt.Fprintln(os.Stderr, "cred-prove: --in (HCRED private key) required")
		hkxExit(1)
	}

	body, rerr := readRawPEM(*in, lblHcredPriv)
	if rerr != nil {
		die("cred-prove", rerr)
	}
	sPoly, cPoly, mPoly, seedH, syndr, n, derr := decodeHcredPriv(body)
	if derr != nil {
		die("cred-prove", derr)
	}

	r := hcredCliRounds
	if rounds > 0 {
		r = rounds
	}

	proof, perr := HcredProve(sPoly, mPoly, cPoly, seedH, syndr, n, r, []byte(*msg))
	if perr != nil {
		die("cred-prove", perr)
	}

	pem := encodeHcredProof(proof, n)
	if werr := writeString(*out, pem); werr != nil {
		die("cred-prove", werr)
	}
}

func cmdCredVerify(args []string) {
	fs := flag.NewFlagSet("cred-verify", flag.ContinueOnError)
	proofPath := fs.String("proof", "", "HCRED PROOF PEM")
	pubkeyPath := fs.String("pubkey", "", "User HCRED PUBLIC (or PRIVATE) KEY PEM")
	credPath := fs.String("cred", "", "HCRED CREDENTIAL PEM (optional; verify issuer binding)")
	issuerPath := fs.String("issuer", "", "Issuer hpks-stern/hpke-stern public key PEM (required with --cred)")
	msg := fs.String("msg", "", "Message bound into the proof")
	roundsS := fs.String("rounds", "", "Rounds to verify (1 to 4096; default: proof's own round count)")
	minR := fs.String("min-rounds", strconv.Itoa(cliMinVerifyRounds),
		"Refuse a proof or credential declaring fewer rounds (TODO #364)")
	parseArgs(fs, args)
	checkKeyLabels("cred-verify", fs) // TODO #366
	rounds := numFlag(fs, "rounds", roundsS, 1, SdfMaxRounds, 0) // TODO #380; 0 = proof's own
	minRounds := numFlag(fs, "min-rounds", minR, 1, SdfMaxRounds, cliMinVerifyRounds)
	sternFloor := cliMinSternRounds // the credential grinds (TODO #500)
	if isSet(fs, "min-rounds") {
		sternFloor = minRounds
	}

	if *proofPath == "" {
		fmt.Fprintln(os.Stderr, "cred-verify: --proof required")
		hkxExit(1)
	}
	if *pubkeyPath == "" {
		fmt.Fprintln(os.Stderr, "cred-verify: --pubkey required")
		hkxExit(1)
	}

	body, rerr := readRawPEM(*proofPath, lblHcredProof)
	if rerr != nil {
		die("cred-verify", rerr)
	}
	proof, proofN, derr := decodeHcredProof(body)
	if derr != nil {
		die("cred-verify", derr)
	}

	requireRounds(len(proof.Rounds), minRounds, "HCRED proof", "cred-verify")
	r := len(proof.Rounds)
	if rounds > 0 {
		r = rounds
	}

	cPoly, mPoly, seedH, syndr, pubN, lerr := loadHcredPubinfo(*pubkeyPath)
	if lerr != nil {
		die("cred-verify", lerr)
	}
	// HcredVerify indexed a narrower proof at the key's n and panicked
	// (TODO #383 stage 3); same text in all CLIs.
	if proofN != pubN {
		fmt.Fprintf(os.Stderr, "cred-verify: proof n is %d, public key n is %d\n", proofN, pubN)
		hkxExit(1)
	}

	msgBytes := []byte(*msg)
	okProof := HcredVerify(mPoly, cPoly, seedH, syndr, proof, pubN, r, msgBytes)
	if !okProof {
		fmt.Println("Verification FAILED (proof)")
		hkxExit(1)
	}

	if *credPath != "" {
		if *issuerPath == "" {
			fmt.Fprintln(os.Stderr, "cred-verify: --cred requires --issuer (hpks-stern public key)")
			hkxExit(1)
		}
		_, credInts, cerr := readPEMInts(*credPath)
		if cerr != nil {
			die("cred-verify", cerr)
		}
		credSig, credSigL, credN, uerr := unpackSternSigAny(credInts, "cred-verify", "HCRED credential")
		if uerr != nil {
			die("cred-verify", uerr)
		}
		if credSigL != nil {
			requireRoundsFull(len(credSigL.Rounds), sternFloor, "HCRED credential", "cred-verify", cliMinSternRounds)
		} else {
			requireRoundsFull(len(credSig.Rounds), sternFloor, "HCRED credential", "cred-verify", cliMinSternRounds)
		}

		issLabel, issInts, ierr := readPEMInts(*issuerPath)
		if ierr != nil {
			die("cred-verify", ierr)
		}
		if issLabel != lblHpksSternPub && issLabel != lblHpkeSternPub {
			fmt.Fprintf(os.Stderr, "cred-verify: --issuer must be an hpks-stern or hpke-stern public key, got %q\n", issLabel)
			hkxExit(1)
		}
		issuerN := sternWireN(issInts[2], "cred-verify")
		if credN != issuerN { // panicked in the Stern verifier (TODO #383 stage 3)
			fmt.Fprintf(os.Stderr, "cred-verify: credential n is %d, issuer key n is %d\n", credN, issuerN)
			hkxExit(1)
		}
		var okCred bool
		if SternIsLong(issuerN) {
			okCred = HcredCredVerifyL(mPoly, cPoly, seedH, syndr, pubN, credSigL,
				sternLField(issInts[1], issuerN, "seed", "cred-verify"),
				sternLField(issInts[0], issuerN, "syndrome", "cred-verify"))
		} else {
			issuerSyn := new(big.Int).SetBytes(issInts[0])
			issuerSeed := NewBitArray(issuerN, new(big.Int).SetBytes(issInts[1]))
			okCred = HcredCredVerify(mPoly, cPoly, seedH, syndr, pubN, credSig, issuerSeed, issuerSyn)
		}
		if !okCred {
			fmt.Println("Verification FAILED (credential)")
			hkxExit(1)
		}
		fmt.Println("Credential OK")
	}

	fmt.Println("Proof OK")
}

// ── enc ───────────────────────────────────────────────────────────────────────

// retiredHpkeStern refuses `enc`/`dec --algo hpke-stern` (TODO #413, v20.0.0).
// The demo ciphertext carried the error vector e', and K = hash(seed, e') needs
// only the PUBLIC seed, so anyone holding the ciphertext and the public key
// decrypted it.
func retiredHpkeStern(sub, algo string) {
	if algo == "hpke-stern" {
		fmt.Fprintf(os.Stderr, "%s: --algo hpke-stern was removed in v20.0.0 (TODO #413): "+
			"its ciphertext carried the error vector, so anyone could decrypt it; "+
			"use --algo hpke-stern-kem\n", sub)
		hkxExit(1)
	}
}

// warnNoIntegrity says on stderr that this mode cannot detect a modified
// ciphertext or a wrong key, from the generated encIntegrity table (TODO #414).
// TODO #459: the format tags each symmetric --algo writes, and each tag's item
// count.  A reader accepts only its own tags: before #459 an unknown tag read
// as tag 0, and hske / hske-nla2 / hske-nla3 read tag 1 or 2 ignoring the nonce
// and auth tag.  Tag 0 stays shared by hske, hske-nla2 and hske-nla3 (SPEC.md
// 5.1).  Same rule and words as the other three CLIs.  Returns the tag.
func symCtTagOK(algo string, ctInts [][]byte) int {
	writers := [3]string{"hske, hske-nla2 or hske-nla3", "hske-nla1",
		"hske-nla1 or hske-nla3 with --aead"}
	elsewhere := [3]string{"hske-duplex", "hske-duplex3", "hske-otp"}
	items := [3]int{3, 4, 5}
	fail := func(format string, a ...interface{}) {
		fmt.Fprintf(os.Stderr, "dec: "+format+"\n", a...)
		hkxExit(1)
	}
	if len(ctInts) < 1 {
		fail("empty ciphertext")
	}
	v := new(big.Int).SetBytes(ctInts[0])
	if v.Cmp(big.NewInt(255)) > 0 {
		fail("unknown ciphertext format tag (above 255)")
	}
	t := int(v.Int64())
	if t >= 3 && t <= 5 {
		fail("this is an %s ciphertext (format tag %d); use --algo %s",
			elsewhere[t-3], t, elsewhere[t-3])
	}
	if t > 2 {
		fail("unknown ciphertext format tag %d", t)
	}
	var ok bool
	switch algo {
	case "hske-nla1":
		ok = t == 1 || t == 2
	case "hske-nla3":
		ok = t == 0 || t == 2
	default:
		ok = t == 0
	}
	if !ok {
		fail("--algo %s does not read format tag %d (written by %s)", algo, t, writers[t])
	}
	if len(ctInts) != items[t] {
		fail("format tag %d has %d items, this ciphertext has %d", t, items[t], len(ctInts))
	}
	return t
}

func warnNoIntegrity(sub, algo string, authenticated bool) {
	r, ok := encIntegrity[algo]
	if ok && (r[0] == "none" || (r[0] == "aead-flag" && !authenticated)) {
		fmt.Fprintf(os.Stderr, "%s: warning: %s\n", sub, r[1])
	}
}

func cmdEnc(args []string) {
	fs := flag.NewFlagSet("enc", flag.ContinueOnError)
	algo   := fs.String("algo", "", "Encryption algorithm")
	key    := fs.String("key", "", "Key file (symmetric algos and HPKE enc uses --pubkey)")
	pubkey := fs.String("pubkey", "", "Recipient public key file (asymmetric algos)")
	in     := fs.String("in", "-", "Plaintext input file")
	out    := fs.String("out", "-", "Ciphertext output PEM file")
	aead   := fs.Bool("aead", false, "HSKE-NL-AEAD authenticated encryption (hske-nla1 only)")
	ad     := fs.String("ad", "", "Associated data bound into the AEAD tag (hske-duplex, hske-duplex3, or hske-nla1 with --aead; refused elsewhere)")
	parseArgs(fs, args)
	retiredHpkeStern("enc", *algo)
	checkKeyLabels("enc", fs) // TODO #366

	if *algo == "" {
		fmt.Fprintln(os.Stderr, "enc: --algo required")
		hkxExit(1)
	}
	aeadFlagsOK("enc", *algo, isSet(fs, "ad"), isSet(fs, "aead"))
	warnNoIntegrity("enc", *algo, *aead)

	inBytes, err := readFile(*in)
	if err != nil {
		die("enc", err)
	}


	switch *algo {
	case "hske-duplex", "hske-duplex3":
		// HSKE-NL-V2/V3-Duplex AEAD (single-pass) — TODO #118, #255
		dplexV3 := *algo == "hske-duplex3"
		if *key == "" {
			fmt.Fprintf(os.Stderr, "enc: --key required for %s\n", *algo)
			hkxExit(1)
		}
		keyInt, n, err := loadKey(*key)
		if err != nil {
			die("enc", err)
		}
		if n != 256 {
			fmt.Fprintf(os.Stderr, "enc: %s requires a 256-bit key\n", *algo)
			hkxExit(1)
		}
		K := NewBitArray(n, keyInt)
		nonce := NewRandBitArray(n)
		var ct, authTag []byte
		if dplexV3 {
			ct, authTag = HskeNlV3DuplexEncrypt(K, nonce, []byte(*ad), inBytes)
		} else {
			ct, authTag = HskeNlV2DuplexEncrypt(K, nonce, []byte(*ad), inBytes)
		}
		pem, err := encodeDuplexCT(nonce.BigInt(), ct, new(big.Int).SetBytes(authTag), n, dplexV3)
		if err != nil {
			die("enc", err)
		}
		if err := writeString(*out, pem); err != nil {
			die("enc", err)
		}

	case "hske-otp":
		// TODO #444: format tag 5, SEQ(5, steps, E, nbits).
		if *key == "" {
			fmt.Fprintln(os.Stderr, "enc: --key required for hske-otp")
			hkxExit(1)
		}
		keyInt, n, err := loadKey(*key)
		if err != nil {
			die("enc", err)
		}
		sym256OK(n, "enc hske-otp", "key")
		nb := n / 8
		oneBlockOK(*algo, len(inBytes), nb)
		P := NewBitArray(n, new(big.Int).SetBytes(msgPad(inBytes, nb)))
		E := HskeOtpEncrypt(P, NewBitArray(n, keyInt))
		tag, _ := derIntSmall(5)
		st, _ := derIntSmall(n/4 + 1)
		ed, _ := derIntBig(E.BigInt(), nb)
		nn, _ := derIntSmall(n)
		seq, err := DerSeqEnc(tag, st, ed, nn)
		if err != nil {
			die("enc", err)
		}
		if err := writeString(*out, PemWrap(lblCT, seq)); err != nil {
			die("enc", err)
		}

	case "hske", "hske-nla1", "hske-nla2", "hske-nla3":
		if *key == "" {
			fmt.Fprintf(os.Stderr, "enc: --key required for %s\n", *algo)
			hkxExit(1)
		}
		keyInt, n, err := loadKey(*key)
		if err != nil {
			die("enc", err)
		}
		if *algo != "hske-nla1" {
			sym256OK(n, "enc "+*algo, "key")
		}
		nb := n / 8
		oneBlockOK(*algo, len(inBytes), nb)
		P := NewBitArray(n, new(big.Int).SetBytes(msgPad(inBytes, nb)))
		K := NewBitArray(n, keyInt)

		var pem string
		switch *algo {
		case "hske":
			E := FscxRevolve(P, K, n/4)
			pem, err = encodeSymCT("hske", E.BigInt(), n, nil)
		case "hske-nla1":
			nonce := NewRandBitArray(n)
			if *aead {
				// HSKE-NL-AEAD (TODO #95): format tag 2 with auth tag
				if n != 256 {
					fmt.Fprintln(os.Stderr, "enc: --aead requires a 256-bit key")
					hkxExit(1)
				}
				ct, authTag := HskeNlAeadEncrypt(K, nonce, []byte(*ad), msgPad(inBytes, nb))
				pem, err = encodeSymCTTag("hske-nla1", new(big.Int).SetBytes(ct), n,
					nonce.BigInt(), new(big.Int).SetBytes(authTag))
				break
			}
			if isSet(fs, "ad") {
				fmt.Fprintln(os.Stderr, "enc: --ad requires --aead")
				hkxExit(1)
			}
			nla1WidthOK(n, "enc", "key")
			E     := HskeNlA1Encrypt(P, K, nonce)
			pem, err = encodeSymCT("hske-nla1", E.BigInt(), n, nonce.BigInt())
		case "hske-nla2":
			if !NlV2KeyIsValid(K) {
				die("enc hske-nla2", errWeakV2Key)
			}
			E := NlFscxRevolveV2(P, K, 3*n/4)
			pem, err = encodeSymCT("hske-nla2", E.BigInt(), n, nil)
		case "hske-nla3":
			// no key check: v3 has no weak class (TODO #255)
			if *aead {
				// HSKE-NL-A3-AEAD (TODO #430): format tag 2 with auth tag;
				// sym256OK above already holds the key to 256 bits.
				nonce := NewRandBitArray(n)
				ct, authTag := HskeNla3AeadEncrypt(K, nonce, []byte(*ad), msgPad(inBytes, nb))
				pem, err = encodeSymCTTag("hske-nla3", new(big.Int).SetBytes(ct), n,
					nonce.BigInt(), new(big.Int).SetBytes(authTag))
				break
			}
			if isSet(fs, "ad") {
				fmt.Fprintln(os.Stderr, "enc: --ad requires --aead")
				hkxExit(1)
			}
			E := NlFscxRevolveV3(P, K, 5*n/8)
			pem, err = encodeSymCT("hske-nla3", E.BigInt(), n, nil)
		}
		if err != nil {
			die("enc", err)
		}
		if err := writeString(*out, pem); err != nil {
			die("enc", err)
		}

	case "hpke", "hpke-nl", "hpke-nl3":
		if *pubkey == "" {
			fmt.Fprintf(os.Stderr, "enc: --pubkey required for %s\n", *algo)
			hkxExit(1)
		}
		_, theirInts, err := readPEMInts(*pubkey)
		if err != nil {
			die("enc", err)
		}
		n := gfWidth(bytesToInt(theirInts[1]), "enc")
		pubBA := NewBitArray(n, new(big.Int).SetBytes(theirInts[0]))
		if !GfPubIsValid(pubBA) {
			die("enc", errors.New("public key is the GF(2^n)* identity/zero element (rejected: degenerate key)"))
		}
		nb := n / 8
		oneBlockOK(*algo, len(inBytes), nb)
		P := NewBitArray(n, new(big.Int).SetBytes(msgPad(inBytes, nb)))
		// r is ours to choose, so for hpke-nl resample past the ~2^-96 short-arc
		// weak-key class (TODO #168, #354) rather than failing an honest encryption.
		var r *BitArray
		var Rba *BitArray
		var encKey *BitArray
		for i := 0; i < 64; i++ {
			r = NewRandBitArray(n)
			Rba = GfPow(GfGenBA(n), r)
			encKey = GfPow(pubBA, r)
			// hpke-nl3 has no affine-degenerate key class to sample past
			// (SecurityProofs-8.md 11.34.4), so it takes the first draw.
			if *algo != "hpke-nl" || NlV2KeyIsValid(encKey) {
				break
			}
			encKey = nil
		}
		if encKey == nil {
			die("enc hpke-nl", errors.New("could not sample a non-degenerate ephemeral key"))
		}

		var pem string
		switch *algo {
		case "hpke":
			E := FscxRevolve(P, encKey, n/4)
			pem, err = encodeAsymCT(Rba.BigInt(), E.BigInt(), n)
		case "hpke-nl3":
			E := NlFscxRevolveV3(P, encKey, 5*n/8)
			pem, err = encodeAsymCT(Rba.BigInt(), E.BigInt(), n)
		default:
			E := NlFscxRevolveV2(P, encKey, n/4)
			pem, err = encodeAsymCT(Rba.BigInt(), E.BigInt(), n)
		}
		if err != nil {
			die("enc", err)
		}
		if err := writeString(*out, pem); err != nil {
			die("enc", err)
		}

	case "hpke-stern-kem":
		if *pubkey == "" {
			fmt.Fprintln(os.Stderr, "enc: --pubkey required for hpke-stern-kem")
			hkxExit(1)
		}
		_, theirInts, err := readPEMInts(*pubkey)
		if err != nil {
			die("enc", err)
		}
		hPub := decodeKemPub(theirInts)
		oneBlockOK(*algo, len(inBytes), 32)
		P := NewBitArray(256, new(big.Int).SetBytes(msgPad(inBytes, 32)))
		syn, c1, K := QcMdpcEncap(hPub, nil)
		Kba := NewBitArray(256, new(big.Int).SetBytes(K))
		E := FscxRevolve(P, Kba, 64)
		pem, err := encodeKemCT(syn, c1, E.BigInt())
		if err != nil {
			die("enc", err)
		}
		if err := writeString(*out, pem); err != nil {
			die("enc", err)
		}

	case "hpke-rnl-kem":
		if *pubkey == "" {
			fmt.Fprintln(os.Stderr, "enc: --pubkey required for hpke-rnl-kem")
			hkxExit(1)
		}
		_, theirInts, err := readPEMInts(*pubkey)
		if err != nil {
			die("enc", err)
		}
		pk := decodeRkemPub(theirInts)
		oneBlockOK(*algo, len(inBytes), 32)
		P := NewBitArray(256, new(big.Int).SetBytes(msgPad(inBytes, 32)))
		ct, K, err := RnlKemEncap(pk)
		if err != nil {
			die("enc", err)
		}
		E := FscxRevolve(P, NewBitArray(256, new(big.Int).SetBytes(K)), 64)
		pem, err := encodeRkemCT(ct, E.BigInt())
		if err != nil {
			die("enc", err)
		}
		if err := writeString(*out, pem); err != nil {
			die("enc", err)
		}

	default:
		fmt.Fprintf(os.Stderr, "enc: unsupported algorithm %q\n", *algo)
		hkxExit(1)
	}
}

// ── dec ───────────────────────────────────────────────────────────────────────

func cmdDec(args []string) {
	fs := flag.NewFlagSet("dec", flag.ContinueOnError)
	algo := fs.String("algo", "", "Decryption algorithm")
	key  := fs.String("key", "", "Key or private key file")
	in   := fs.String("in", "-", "Ciphertext PEM input file")
	out  := fs.String("out", "-", "Plaintext output file")
	ad   := fs.String("ad", "", "Associated data for AEAD ciphertexts (must match enc --ad; refused on algos without AEAD)")
	parseArgs(fs, args)
	retiredHpkeStern("dec", *algo)
	checkKeyLabels("dec", fs) // TODO #366

	if *algo == "" {
		fmt.Fprintln(os.Stderr, "dec: --algo required")
		hkxExit(1)
	}
	aeadFlagsOK("dec", *algo, isSet(fs, "ad"), false)
	// hske-nla1's integrity is the ciphertext's (format tag 2): warned below.
	warnNoIntegrity("dec", *algo, aeadAlgo(*algo))

	switch *algo {
	case "hske-duplex", "hske-duplex3":
		// HSKE-NL-V2/V3-Duplex AEAD (single-pass) — TODO #118, #255
		dplexV3 := *algo == "hske-duplex3"
		if *key == "" {
			fmt.Fprintf(os.Stderr, "dec: --key required for %s\n", *algo)
			hkxExit(1)
		}
		keyInt, keyBits, err := loadKey(*key)
		if err != nil {
			die("dec", err)
		}
		sym256OK(keyBits, "dec "+*algo, "key")
		_, ctInts, err := readPEMInts(*in)
		if err != nil {
			die("dec", err)
		}
		wantFmt := 3
		if dplexV3 {
			wantFmt = 4
		}
		if len(ctInts) < 6 || bytesToInt(ctInts[0]) != wantFmt {
			fmt.Fprintf(os.Stderr, "dec: not a V%d-Duplex (format %d) ciphertext\n",
				wantFmt-1, wantFmt)
			hkxExit(1)
		}
		n := bytesToInt(ctInts[5])
		sym256OK(n, "dec "+*algo, "ciphertext")
		K := NewBitArray(n, keyInt)
		nonce := NewBitArray(n, new(big.Int).SetBytes(ctInts[1]))
		// The declared length sizes the buffer.  It cannot exceed the payload
		// field's own upper bound, and the payload cannot be longer than the
		// length claiming to describe it; shorter is legal (DER strips leading
		// zero bytes) and FillBytes zero-pads it.
		derBudget := 0
		for _, it := range ctInts {
			derBudget += len(it)
		}
		ctLen := bounded(wireInt(ctInts[2], "declared ciphertext length", "dec"),
			0, derBudget, "declared ciphertext length", "dec")
		// Compare SIGNIFICANT bytes: an empty payload is the INTEGER 0, one
		// 00 byte in DER, which was refused here from TODO #239 until #370.
		payload := ctInts[3]
		for len(payload) > 0 && payload[0] == 0 {
			payload = payload[1:]
		}
		if len(payload) > ctLen {
			fmt.Fprintf(os.Stderr, "dec: V%d-Duplex ciphertext declares %d bytes "+
				"but carries %d\n", wantFmt-1, ctLen, len(payload))
			hkxExit(1)
		}
		ct := make([]byte, ctLen)
		if ctLen > 0 {
			new(big.Int).SetBytes(ctInts[3]).FillBytes(ct)
		}
		authTag := fitBytes(ctInts[4], 32, "authentication tag", "dec")
		var pt []byte
		var ok bool
		if dplexV3 {
			pt, ok = HskeNlV3DuplexDecrypt(K, nonce, []byte(*ad), ct, authTag)
		} else {
			pt, ok = HskeNlV2DuplexDecrypt(K, nonce, []byte(*ad), ct, authTag)
		}
		if !ok {
			fmt.Fprintln(os.Stderr, "dec: authentication tag mismatch — "+
				"ciphertext corrupt, wrong key, or wrong --ad")
			hkxExit(1)
		}
		if err := writeBytes(*out, pt); err != nil {
			die("dec", err)
		}
		return

	case "hske-otp":
		// TODO #444: format tag 5, SEQ(5, steps, E, nbits).
		if *key == "" {
			fmt.Fprintln(os.Stderr, "dec: --key required for hske-otp")
			hkxExit(1)
		}
		keyInt, keyBits, err := loadKey(*key)
		if err != nil {
			die("dec", err)
		}
		sym256OK(keyBits, "dec hske-otp", "key")
		_, ctInts, err := readPEMInts(*in)
		if err != nil {
			die("dec", err)
		}
		if len(ctInts) != 4 || bytesToInt(ctInts[0]) != 5 {
			fmt.Fprintln(os.Stderr, "dec: not an hske-otp ciphertext (format tag 5); "+
				"use the --algo that produced it")
			hkxExit(1)
		}
		n := wireInt(ctInts[3], "n", "dec")
		sym256OK(n, "dec hske-otp", "ciphertext")
		E := NewBitArray(n, new(big.Int).SetBytes(ctInts[2]))
		D := HskeOtpDecrypt(E, NewBitArray(n, keyInt))
		if err := writeBytes(*out, D.Bytes()); err != nil {
			die("dec", err)
		}
		return

	case "hske", "hske-nla1", "hske-nla2", "hske-nla3":
		if *key == "" {
			fmt.Fprintf(os.Stderr, "dec: --key required for %s\n", *algo)
			hkxExit(1)
		}
		keyInt, keyBits, err := loadKey(*key)
		if err != nil {
			die("dec", err)
		}
		if *algo != "hske-nla1" {
			sym256OK(keyBits, "dec "+*algo, "key")
		}
		_, ctInts, err := readPEMInts(*in)
		if err != nil {
			die("dec", err)
		}
		// ctInts[0] = fmt tag; tag 1 → nonce present; tag 2 → AEAD (TODO #95).
		// symCtTagOK refuses a tag this --algo does not write (TODO #459).
		fmtTag := symCtTagOK(*algo, ctInts)
		if fmtTag == 2 && *algo == "hske-nla3" {
			// HSKE-NL-A3-AEAD (TODO #430): verify-then-decrypt
			if len(ctInts) != 5 {
				die("dec", checkDerItemsExact(lblCT, ctInts, 5))
			}
			n := wireInt(ctInts[4], "n", "dec")
			sym256OK(n, "dec "+*algo, "ciphertext")
			K := NewBitArray(n, keyInt)
			nonce := NewBitArray(n, new(big.Int).SetBytes(ctInts[1]))
			ct := fitBytes(ctInts[2], n/8, "ciphertext", "dec")
			authTag := fitBytes(ctInts[3], 32, "authentication tag", "dec")
			pt, ok := HskeNla3AeadDecrypt(K, nonce, []byte(*ad), ct, authTag)
			if !ok {
				fmt.Fprintln(os.Stderr, "dec: authentication tag mismatch — "+
					"ciphertext corrupt, wrong key, or wrong --ad")
				hkxExit(1)
			}
			if err := writeBytes(*out, pt); err != nil {
				die("dec", err)
			}
			return
		}
		if fmtTag == 2 {
			if *algo != "hske-nla1" {
				fmt.Fprintln(os.Stderr, "dec: AEAD ciphertext requires --algo hske-nla1 or hske-nla3")
				hkxExit(1)
			}
			if len(ctInts) != 5 {
				die("dec", checkDerItemsExact(lblCT, ctInts, 5))
			}
			n := wireInt(ctInts[4], "n", "dec")
			nla1WidthOK(n, "dec", "ciphertext")
			K := NewBitArray(n, keyInt)
			nonce := NewBitArray(n, new(big.Int).SetBytes(ctInts[1]))
			ct := fitBytes(ctInts[2], n/8, "ciphertext", "dec")
			authTag := fitBytes(ctInts[3], 32, "authentication tag", "dec")
			pt, ok := HskeNlAeadDecrypt(K, nonce, []byte(*ad), ct, authTag)
			if !ok {
				fmt.Fprintln(os.Stderr, "dec: authentication tag mismatch — "+
					"ciphertext corrupt, wrong key, or wrong --ad")
				hkxExit(1)
			}
			if err := writeBytes(*out, pt); err != nil {
				die("dec", err)
			}
			return
		}
		var EInt, nonceInt *big.Int
		var n int
		if fmtTag == 1 {
			if len(ctInts) != 4 {
				die("dec", checkDerItemsExact(lblCT, ctInts, 4))
			}
			EInt    = new(big.Int).SetBytes(ctInts[2])
			n       = wireInt(ctInts[3], "n", "dec")
			nonceInt = new(big.Int).SetBytes(ctInts[1])
		} else {
			if len(ctInts) != 3 {
				die("dec", checkDerItemsExact(lblCT, ctInts, 3))
			}
			EInt = new(big.Int).SetBytes(ctInts[1])
			n    = wireInt(ctInts[2], "n", "dec")
		}
		if *algo != "hske-nla1" {
			sym256OK(n, "dec "+*algo, "ciphertext")
		} else {
			nla1WidthOK(n, "dec", "ciphertext")
		}
		K := NewBitArray(n, keyInt)
		E := NewBitArray(n, EInt)

		var D *BitArray
		switch *algo {
		case "hske":
			D = FscxRevolve(E, K, 3*n/4)
		case "hske-nla1":
			// TODO #378: format tag 1 has no tag to bind associated data to.
			if isSet(fs, "ad") {
				fmt.Fprintln(os.Stderr, "dec: --ad given, but this hske-nla1 ciphertext "+
					"is not an AEAD one (it has no tag to bind it to)")
				hkxExit(1)
			}
			warnNoIntegrity("dec", *algo, false)
			if nonceInt == nil {
				fmt.Fprintln(os.Stderr, "dec: hske-nla1 ciphertext missing nonce")
				hkxExit(1)
			}
			nla1WidthOK(keyBits, "dec", "key")
			nla1WidthOK(n, "dec", "ciphertext")
			nla1SameWidth(keyBits, n, "dec")
			nonce := NewBitArray(n, nonceInt)
			D      = HskeNlA1Decrypt(E, K, nonce)
		case "hske-nla2":
			if !NlV2KeyIsValid(K) {
				die("dec hske-nla2", errWeakV2Key)
			}
			D = NlFscxRevolveV2Inv(E, K, 3*n/4)
		case "hske-nla3":
			// TODO #378 / #430: a ciphertext without a tag has nothing to bind
			// associated data to.
			if isSet(fs, "ad") {
				fmt.Fprintln(os.Stderr, "dec: --ad given, but this hske-nla3 ciphertext "+
					"is not an AEAD one (it has no tag to bind it to)")
				hkxExit(1)
			}
			warnNoIntegrity("dec", *algo, false)
			// no key check: v3 has no weak class (TODO #255)
			D = NlFscxRevolveV3Inv(E, K, 5*n/8)
		}
		if err := writeBytes(*out, D.Bytes()); err != nil {
			die("dec", err)
		}

	case "hpke", "hpke-nl", "hpke-nl3":
		if *key == "" {
			fmt.Fprintf(os.Stderr, "dec: --key required for %s\n", *algo)
			hkxExit(1)
		}
		_, ourInts, err := readPEMInts(*key)
		if err != nil {
			die("dec", err)
		}
		_, ctInts, err := readPEMInts(*in)
		if err != nil {
			die("dec", err)
		}
		n    := gfWidth(bytesToInt(ourInts[2]), "dec")
		// TODO #383: a ciphertext at another width is refused
		if cn := new(big.Int).SetBytes(ctInts[len(ctInts)-1]); !cn.IsInt64() || cn.Int64() != int64(n) {
			die("dec", fmt.Errorf("ciphertext n is %s, private key n is %d", cn, n))
		}
		priv := NewBitArray(n, new(big.Int).SetBytes(ourInts[0]))
		R    := NewBitArray(n, new(big.Int).SetBytes(ctInts[0]))
		if !GfPubIsValid(R) {
			die("dec", errors.New("ciphertext R is the GF(2^n)* identity/zero element (rejected: degenerate key)"))
		}
		EInt := new(big.Int).SetBytes(ctInts[1])
		decKey := GfPow(R, priv)
		E      := NewBitArray(n, EInt)

		var D *BitArray
		switch *algo {
		case "hpke":
			D = FscxRevolve(E, decKey, 3*n/4)
		case "hpke-nl3":
			D = NlFscxRevolveV3Inv(E, decKey, 5*n/8)
		default:
			if !NlV2KeyIsValid(decKey) {
				die("dec hpke-nl", errWeakV2Key)
			}
			D = NlFscxRevolveV2Inv(E, decKey, n/4)
		}
		if err := writeBytes(*out, D.Bytes()); err != nil {
			die("dec", err)
		}

	case "hpke-stern-kem":
		if *key == "" {
			fmt.Fprintln(os.Stderr, "dec: --key required for hpke-stern-kem")
			hkxExit(1)
		}
		_, ourInts, err := readPEMInts(*key)
		if err != nil {
			die("dec", err)
		}
		_, ctInts, err := readPEMInts(*in)
		if err != nil {
			die("dec", err)
		}
		sup0, sup1, _, _ := decodeKemPriv(ourInts)
		syn, EInt, c1 := decodeKemCT(ctInts)
		// Implicit rejection (TODO #235): no failure path — a DFR event or a
		// corrupt ciphertext decrypts to garbage rather than reporting.
		K := QcMdpcDecapBgf(syn, c1, sup0, sup1)
		Kba := NewBitArray(256, new(big.Int).SetBytes(K))
		E := NewBitArray(256, EInt)
		D := FscxRevolve(E, Kba, 192)
		if err := writeBytes(*out, D.Bytes()); err != nil {
			die("dec", err)
		}

	case "hpke-rnl-kem":
		if *key == "" {
			fmt.Fprintln(os.Stderr, "dec: --key required for hpke-rnl-kem")
			hkxExit(1)
		}
		_, ourInts, err := readPEMInts(*key)
		if err != nil {
			die("dec", err)
		}
		ctLbl, ctInts, err := readPEMInts(*in)
		if err != nil {
			die("dec", err)
		}
		if ctLbl != lblRkemCT {
			die("dec", fmt.Errorf("expected HPKE-RNL-KEM CIPHERTEXT PEM, got %s", ctLbl))
		}
		sk := decodeRkemPriv(ourInts)
		ct := append(fitBytes(ctInts[0], RnlKemUBytes, "u", "dec"),
			fitBytes(ctInts[1], RnlKemCTBytes-RnlKemUBytes, "v", "dec")...)
		// Implicit rejection: a tampered ciphertext decrypts to garbage.
		K, err := RnlKemDecap(sk, ct)
		if err != nil {
			die("dec", err)
		}
		E := NewBitArray(256, new(big.Int).SetBytes(ctInts[2]))
		D := FscxRevolve(E, NewBitArray(256, new(big.Int).SetBytes(K)), 192)
		if err := writeBytes(*out, D.Bytes()); err != nil {
			die("dec", err)
		}

	default:
		fmt.Fprintf(os.Stderr, "dec: unsupported algorithm %q\n", *algo)
		hkxExit(1)
	}
}

// ── sign ──────────────────────────────────────────────────────────────────────

func cmdSign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	algo   := fs.String("algo", "", "Signature algorithm (hpks|hpks-nl|hpks-stern)")
	key    := fs.String("key", "", "Private key file")
	in     := fs.String("in", "-", "Message input file")
	digest := fs.String("digest", "", "Pre-hash: hfscx-256 (default) or none (pad/truncate to 32 bytes)")
	out    := fs.String("out", "-", "Signature PEM output file")
	ring   := fs.String("ring", "", "hpks-ring: comma-separated member public-key PEM paths")
	roundsS := fs.String("rounds", "", "ZKP/Stern-F rounds, 1 to 4096 (nl-zkboo, nl-zkbpp, hpks-stern, hpks-ring; "+
		"default: the 128-bit count every verifier requires unless it passes "+
		"--min-rounds: 219 for nl-zkboo/nl-zkbpp, 206 for hpks-stern/hpks-ring, "+
		"which grind 8 bits; TODO #364, #500)")
	parseArgs(fs, args)
	checkKeyLabels("sign", fs) // TODO #366
	// TODO #380: an explicit 0 used to read as omitted (the default), and 5000 signed
	// a signature every verifier refuses.  0 here means "not given".
	rounds := numFlag(fs, "rounds", roundsS, 1, SdfMaxRounds, 0)
	digestValue("sign", digest)

	if *algo == "" || *key == "" {
		fmt.Fprintln(os.Stderr, "sign: --algo and --key required")
		hkxExit(1)
	}

	inBytes, err := readFile(*in)
	if err != nil {
		die("sign", err)
	}
	if *digest == "hfscx-256" {
		inBytes = Hfscx256(inBytes, nil)
	}

	zkpRounds := ZkpNlProdRounds
	if rounds > 0 {
		zkpRounds = rounds
	}
	// The CLI default is the 128-bit count, not the suite's SdfRounds demo
	// value: verifiers refuse fewer unless asked (TODO #364).
	sternRounds := SdfProductionRounds
	if rounds > 0 {
		sternRounds = rounds
	}

	// ZKP-NL: raw binary PEM — must not call readPEMInts
	if *algo == "nl-zkboo" {
		body, rerr := readRawPEM(*key, lblZkpNlPriv)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "sign nl-zkboo: %v\n", rerr)
			hkxExit(1)
		}
		A, B, y, zkpN, derr := decodeZkpNlPriv(body)
		if derr != nil {
			die("sign", derr)
		}
		proof, perr := ZkpNlProve(A, B, y, zkpN, zkpRounds, msgPad(inBytes, 32))
		if perr != nil {
			die("sign", perr)
		}
		pem := encodeZkpNlProof(proof, zkpN)
		if werr := writeString(*out, pem); werr != nil {
			die("sign", werr)
		}
		return
	}

	// ZKB++: compact ZKP-NL encoding
	if *algo == "nl-zkbpp" {
		body, rerr := readRawPEM(*key, lblZkpNlPriv)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "sign nl-zkbpp: %v\n", rerr)
			hkxExit(1)
		}
		A, B, y, zkpN, derr := decodeZkpNlPriv(body)
		if derr != nil {
			die("sign", derr)
		}
		proof, perr := ZkpNlProvepp(A, B, y, zkpN, zkpRounds, msgPad(inBytes, 32))
		if perr != nil {
			die("sign", perr)
		}
		pem := encodeZkpNlPpProof(proof, zkpN)
		if werr := writeString(*out, pem); werr != nil {
			die("sign", werr)
		}
		return
	}

	if *algo == "hpks-wots" || *algo == "hpks-xmss" {
		otsRequireKeyFile("sign", *key, "--key") // TODO #420
	}
	_, ourInts, err := readPEMInts(*key)
	if err != nil {
		die("sign", err)
	}

	switch *algo {
	case "rnl-sigma":
		// derive Cp from stored s and m_blind
		zkpN := rnlWireN(ourInts[2], "sign")
		zkpS := unpackPolyRaw(ourInts[0], zkpN, 4)
		zkpM := unpackPolyRaw(ourInts[1], zkpN, 4)
		ms   := RnlPolyMul(zkpM, zkpS, RnlQ, zkpN)
		zkpCp := RnlRound(ms, RnlQ, RnlP)
		w, c, z, serr := RnlSigmaSign(zkpS, zkpM, zkpCp, zkpN, msgPad(inBytes, 32))
		if serr != nil {
			die("sign", serr)
		}
		pem := encodeZkpRnlProof(w, c, z, zkpN)
		if werr := writeString(*out, pem); werr != nil {
			die("sign", werr)
		}
		return

	case "hpks", "hpks-nl":
		privInt := new(big.Int).SetBytes(ourInts[0])
		n       := gfWidth(bytesToInt(ourInts[2]), "sign")
		msg  := NewBitArray(n, new(big.Int).SetBytes(msgPad(inBytes, n/8)))
		priv := NewBitArray(n, privInt)

		// TODO #308: call the suite operation rather than transcribing it.
		// HpksSign/HpksNlSign draw the Schnorr nonce themselves, so the draw
		// this CLI used to make now lands in a censused suite consumer.  e is
		// recomputed here because it travels in the signature PEM and the
		// suite operation returns only (R, s).
		var R *BitArray
		var sBa *BitArray
		var e *BitArray
		if *algo == "hpks" {
			R, sBa = HpksSign(msg, priv)
			e = FscxRevolve(R, msg, n/4)
		} else {
			R, sBa = HpksNlSign(msg, priv)
			e = HpksNlChallenge(R, msg)
		}
		pem, err := encodeSchnorrSig(sBa.BigInt(), R.BigInt(), e.BigInt(), n)
		if err != nil {
			die("sign", err)
		}
		if err := writeString(*out, pem); err != nil {
			die("sign", err)
		}

	case "hpks-stern":
		n    := sternWireN(ourInts[2], "sign")
		sternDemoWarning(n)
		msg  := sternMsg(inBytes, n)
		var pem string
		if SternIsLong(n) {
			lsig := HpksSternLSign(msg, sternLField(ourInts[0], n, "e", "sign"),
				sternLField(ourInts[1], n, "seed", "sign"), sternRounds)
			pem, err = packSternLSig(lsig, n, lblSig)
		} else {
			e    := NewBitArray(n, new(big.Int).SetBytes(ourInts[0]))
			seed := NewBitArray(n, new(big.Int).SetBytes(ourInts[1]))
			sig  := HpksSternFSign(msg, e, seed, sternRounds)
			pem, err = packSternSig(sig, n)
		}
		if err != nil {
			die("sign", err)
		}
		if err := writeString(*out, pem); err != nil {
			die("sign", err)
		}

	case "hpks-ring":
		if *ring == "" {
			fmt.Fprintln(os.Stderr, "hpks-ring sign: --ring (comma-separated member public keys) required")
			hkxExit(1)
		}
		n := sternWireN(ourInts[2], "sign")
		sternDemoWarning(n)
		e := sternLField(ourInts[0], n, "e", "sign")
		seed := sternLField(ourInts[1], n, "seed", "sign")
		var syn []byte
		if SternIsLong(n) {
			syn = SternLSyndrome(seed, e)[n/8-n/16:]
		} else {
			syn = SternSyndromeBE(SternSyndrome(NewFromBytes(seed, 0, n), NewFromBytes(e, 0, n)), n)
		}
		members, ringN := loadRing(*ring)
		if ringN != n {
			fmt.Fprintf(os.Stderr, "hpks-ring sign: signer n=%d != ring n=%d\n", n, ringN)
			hkxExit(1)
		}
		// The signer's own public key, matched by seed AND syndrome.
		j := -1
		for idx, m := range members {
			if bytes.Equal(m.Seed, seed) && bytes.Equal(m.Syndrome, syn) {
				j = idx
				break
			}
		}
		if j < 0 {
			fmt.Fprintln(os.Stderr, "hpks-ring sign: signer's public key is not in --ring "+
				"(run pkey --pubout on the signer key and include it)")
			hkxExit(1)
		}
		rsig, err := HpksSternRingSign(msgPad(inBytes, 32), e, j, members, n, sternRounds)
		if err != nil {
			die("hpks-ring sign", err)
		}
		if err := writeString(*out, encodeRingSig(rsig, n, len(members), sternRounds)); err != nil {
			die("sign", err)
		}
		fmt.Fprintf(os.Stderr, "Ring signature created (k=%d); signer index is hidden.\n", len(members))

	case "hpks-wots":
		if wotsIsUsed(*key) {
			fmt.Fprintln(os.Stderr, "sign: this HPKS-WOTS key was already used — WOTS keys "+
				"are ONE-TIME. Generate a fresh key (genpkey --algo hpks-wots).")
			hkxExit(1)
		}
		seed := fitBytes(ourInts[0], 32, "WOTS seed", "sign")
		var leafIdx uint32
		if len(ourInts) >= 2 {
			leafIdx = uint32(wireInt(ourInts[1], "WOTS leaf index", "sign"))
		}
		wotsWriteIdx(*key, 1) // TODO #417: burn the key before the signature exists
		sig := HpksWotsSign(inBytes, seed, leafIdx)
		pem := encodeWotsBlobPEM(sig, lblHpksWotsSig)
		if err := writeString(*out, pem); err != nil {
			die("sign", err)
		}
		fmt.Fprintln(os.Stderr, "HPKS-WOTS key burned (one-time use); do not sign again with it.")

	case "hpks-xmss":
		label, xmssInts, rerr := readPEMInts(*key)
		if rerr != nil {
			die("sign", rerr)
		}
		if label != lblHpksXmssPriv {
			fmt.Fprintf(os.Stderr, "sign: expected HPKS-XMSS private key, got %q\n", label)
			hkxExit(1)
		}
		seed := fitBytes(xmssInts[0], 32, "XMSS seed", "sign")
		h := bounded(wireInt(xmssInts[1], "XMSS height", "sign"), 1, xmssMaxH,
			"XMSS height", "sign")
		numLeaves := 1 << uint(h)
		blob := alignBlob(xmssInts[3], numLeaves*32)
		leafHashes := make([][]byte, numLeaves)
		for i := 0; i < numLeaves; i++ {
			leafHashes[i] = blob[i*32 : (i+1)*32]
		}
		kp := &HpksXmssKeypair{MasterSeed: seed, Root: HaccumRoot(leafHashes), LeafHashes: leafHashes}

		leafIdx := xmssReadIdx(*key, numLeaves)
		if leafIdx >= numLeaves {
			fmt.Fprintf(os.Stderr, "sign: XMSS key exhausted (%d leaves used). Generate a new key.\n",
				numLeaves)
			hkxExit(1)
		}
		xmssWriteIdx(*key, leafIdx+1) // TODO #417: consume the leaf before its signature exists
		sig, serr := HpksXmssSign(inBytes, kp, leafIdx)
		if serr != nil {
			die("sign", serr)
		}

		sigBlob := wotsBlobPack(sig.WotsSig)
		pathBlob := make([]byte, 0, len(sig.AuthPath)*32)
		for _, s := range sig.AuthPath {
			pathBlob = append(pathBlob, s...)
		}
		ld, e1 := derIntSmall(leafIdx)
		sd, e2 := derIntBig(new(big.Int).SetBytes(sigBlob), len(sigBlob))
		pd, e3 := derIntBig(new(big.Int).SetBytes(pathBlob), len(pathBlob))
		hd, e4 := derIntSmall(len(sig.AuthPath))
		nd, e5 := derIntSmall(256)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
			fmt.Fprintln(os.Stderr, "sign: DER encode error")
			hkxExit(1)
		}
		seq, e6 := DerSeqEnc(ld, sd, pd, hd, nd)
		if e6 != nil {
			die("sign", e6)
		}
		pem := PemWrap(lblHpksXmssSig, seq)
		if werr := writeString(*out, pem); werr != nil {
			die("sign", werr)
		}
		fmt.Fprintf(os.Stderr, "XMSS leaf %d used; %d leaves remaining.\n",
			leafIdx, numLeaves-leafIdx-1)

	default:
		fmt.Fprintf(os.Stderr, "sign: unsupported algorithm %q\n", *algo)
		hkxExit(1)
	}
}

// ── verify ────────────────────────────────────────────────────────────────────

func cmdVerify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	algo   := fs.String("algo", "", "Signature algorithm")
	pubkey := fs.String("pubkey", "", "Public key file")
	in     := fs.String("in", "-", "Message input file")
	digest := fs.String("digest", "", "Pre-hash: hfscx-256 (default) or none (pad/truncate to 32 bytes)")
	sig    := fs.String("sig", "", "Signature PEM file")
	ring   := fs.String("ring", "", "hpks-ring: comma-separated member public-key PEM paths")
	minR   := fs.String("min-rounds", strconv.Itoa(cliMinVerifyRounds),
		"Refuse hpks-stern/hpks-ring/nl-zkboo/nl-zkbpp artifacts declaring fewer rounds (TODO #364)")
	parseArgs(fs, args)
	checkKeyLabels("verify", fs) // TODO #366
	digestValue("verify", digest)
	minRounds := numFlag(fs, "min-rounds", minR, 1, SdfMaxRounds, cliMinVerifyRounds) // TODO #380
	sternFloor := cliMinSternRounds // the Stern artifacts grind (TODO #500)
	if isSet(fs, "min-rounds") {
		sternFloor = minRounds
	}

	if *algo == "" || *sig == "" {
		fmt.Fprintln(os.Stderr, "verify: --algo and --sig required")
		hkxExit(1)
	}
	if *algo != "hpks-t" && *algo != "hpks-ring" && *pubkey == "" {
		fmt.Fprintln(os.Stderr, "verify: --pubkey required")
		hkxExit(1)
	}

	inBytes, err := readFile(*in)
	if err != nil {
		die("verify", err)
	}
	if *digest == "hfscx-256" {
		inBytes = Hfscx256(inBytes, nil)
	}

	// hpks-ring: anonymous ring verification against --ring members (TODO #415).
	if *algo == "hpks-ring" {
		if *ring == "" {
			fmt.Fprintln(os.Stderr, "hpks-ring verify: --ring (comma-separated member public keys) required")
			hkxExit(1)
		}
		members, n := loadRing(*ring)
		rsig, sigN, sigK, sigRounds := decodeRingSig(*sig)
		requireRoundsFull(sigRounds, sternFloor, "hpks-ring signature", "verify", cliMinSternRounds)
		if sigN != n {
			fmt.Fprintf(os.Stderr, "hpks-ring verify: signature n=%d != ring n=%d\n", sigN, n)
			hkxExit(1)
		}
		if sigK != len(members) {
			fmt.Fprintf(os.Stderr, "hpks-ring verify: signature ring size %d != %d provided members\n",
				sigK, len(members))
			hkxExit(1)
		}
		if HpksSternRingVerify(msgPad(inBytes, 32), rsig, members, n, sigRounds) {
			fmt.Println("Signature OK")
			hkxExit(0)
		}
		fmt.Println("Verification FAILED")
		hkxExit(1)
	}

	// hpks-t: checked against --pubkey's group (TODO #412), in cmdThresholdVerify.
	if *algo == "hpks-t" {
		// Pass --in, --sig, --digest and --pubkey directly from parsed values.
		tvArgs := []string{"--sig", *sig, "--in", *in, "--pubkey", *pubkey}
		// digestValue normalised none to "", which threshold-verify would now
		// read as the hfscx-256 default (TODO #365): forward it explicitly.
		fwd := *digest
		if fwd == "" {
			fwd = "none"
		}
		tvArgs = append(tvArgs, "--digest", fwd)
		cmdThresholdVerify(tvArgs)
		return
	}

	// ZKP-NL: raw binary PEM — must not call readPEMInts
	if *algo == "nl-zkboo" {
		pubBody, rerr := readRawPEM(*pubkey, lblZkpNlPub)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "verify nl-zkboo: %v\n", rerr)
			hkxExit(1)
		}
		B, y, zkpN, derr := decodeZkpNlPub(pubBody)
		if derr != nil {
			die("verify", derr)
		}
		proofBody, perr := readRawPEM(*sig, lblZkpNlProof)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "verify nl-zkboo: %v\n", perr)
			hkxExit(1)
		}
		// TODO #408: a proof over another n is not about this key, and its
		// fields are sized from its own n, so compare before reading them.
		if len(proofBody) >= 4 {
			if hn := int(binary.BigEndian.Uint32(proofBody[0:4])); hn != zkpN {
				die("verify", fmt.Errorf("proof n mismatch with pubkey n (%d vs %d)", hn, zkpN))
			}
		}
		proof, prfN, uerr := decodeZkpNlProof(proofBody)
		if uerr != nil {
			die("verify", uerr)
		}
		// The proof carries its own n; a proof for a different width is not a
		// proof about this key.  C has always checked this (TODO #275).
		if prfN != zkpN {
			die("verify", fmt.Errorf("proof n mismatch with pubkey n (%d vs %d)", prfN, zkpN))
		}
		requireRounds(len(proof), minRounds, "nl-zkboo proof", "verify")
		if ZkpNlVerify(B, y, zkpN, len(proof), msgPad(inBytes, 32), proof) {
			fmt.Println("Signature OK")
			hkxExit(0)
		} else {
			fmt.Println("Verification FAILED")
			hkxExit(1)
		}
	}

	// ZKB++: compact ZKP-NL verify
	if *algo == "nl-zkbpp" {
		pubBody, rerr := readRawPEM(*pubkey, lblZkpNlPub)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "verify nl-zkbpp: %v\n", rerr)
			hkxExit(1)
		}
		B, y, zkpN, derr := decodeZkpNlPub(pubBody)
		if derr != nil {
			die("verify", derr)
		}
		proofBody, perr := readRawPEM(*sig, lblZkpNlPpSig)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "verify nl-zkbpp: %v\n", perr)
			hkxExit(1)
		}
		// TODO #408: a proof over another n is not about this key, and its
		// fields are sized from its own n, so compare before reading them.
		if len(proofBody) >= 4 {
			if hn := int(binary.BigEndian.Uint32(proofBody[0:4])); hn != zkpN {
				die("verify", fmt.Errorf("proof n mismatch with pubkey n (%d vs %d)", hn, zkpN))
			}
		}
		proof, _, uerr := decodeZkpNlPpProof(proofBody)
		if uerr != nil {
			die("verify", uerr)
		}
		requireRounds(len(proof), minRounds, "nl-zkbpp proof", "verify")
		if ZkpNlVerifypp(B, y, zkpN, len(proof), msgPad(inBytes, 32), proof) {
			fmt.Println("Signature OK")
			hkxExit(0)
		} else {
			fmt.Println("Verification FAILED")
			hkxExit(1)
		}
	}

	_, theirInts, err := readPEMInts(*pubkey)
	if err != nil {
		die("verify", err)
	}

	switch *algo {
	case "rnl-sigma":
		// HKEX-RNL public key: theirInts[0]=C (2B/coeff), theirInts[1]=mBlind (4B/coeff), theirInts[2]=n
		zkpN  := rnlWireN(theirInts[2], "verify")
		zkpCp := unpackPolyRaw(theirInts[0], zkpN, 2)
		zkpM  := unpackPolyRaw(theirInts[1], zkpN, 4)

		proofBody, perr := readRawPEM(*sig, lblZkpRnlProof)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "verify rnl-sigma: %v\n", perr)
			hkxExit(1)
		}
		w, c, z, prfN, derr := decodeZkpRnlProof(proofBody)
		if derr != nil {
			die("verify", derr)
		}
		// A proof over a different ring is not a proof about this key; C and
		// Java both refuse it, and Go reached the verifier instead (TODO #275).
		if prfN != zkpN {
			die("verify", fmt.Errorf("ring size mismatch (pubkey n=%d, proof n=%d)", zkpN, prfN))
		}
		if RnlSigmaVerify(zkpM, zkpCp, zkpN, msgPad(inBytes, 32), w, c, z) {
			fmt.Println("Signature OK")
			hkxExit(0)
		} else {
			fmt.Println("Verification FAILED")
			hkxExit(1)
		}

	case "hpks", "hpks-nl":
		n   := gfWidth(bytesToInt(theirInts[1]), "verify")
		pub := NewBitArray(n, new(big.Int).SetBytes(theirInts[0]))
		if !GfPubIsValid(pub) {
			die("verify", errors.New("public key is the GF(2^n)* identity/zero element (rejected: degenerate key)"))
		}
		msg := NewBitArray(n, new(big.Int).SetBytes(msgPad(inBytes, n/8)))

		_, sigInts, err := readPEMInts(*sig)
		if err != nil {
			die("verify", err)
		}
		if len(sigInts) != 4 {
			die("verify", fmt.Errorf("malformed PEM '%s': %d DER items, expected 4", lblSig, len(sigInts)))
		}
		sInt := new(big.Int).SetBytes(sigInts[0])
		R    := new(big.Int).SetBytes(sigInts[1])
		eStored := new(big.Int).SetBytes(sigInts[2])
		if sn := new(big.Int).SetBytes(sigInts[3]); !sn.IsInt64() || sn.Int64() != int64(n) {
			die("verify", fmt.Errorf("signature n is %s, public key n is %d", sn, n))
		}

		// e_v = challenge recomputed from R and msg
		var eV *BitArray
		if *algo == "hpks" {
			eV = FscxRevolve(NewBitArray(n, R), msg, n/4)
		} else {
			eV = HpksNlChallenge(NewBitArray(n, R), msg)
		}
		// Verify: g^s * pub^(e_recomputed) == R  (matches Python verify)
		lhs := GfMul(GfPow(GfGenBA(n), NewBitArray(n, sInt)), GfPow(pub, eV))
		if lhs.BigInt().Cmp(R) != 0 {
			fmt.Println("Verification FAILED")
			hkxExit(1)
		}
		// TODO #372: the stored challenge is part of the signature's bytes, so
		// one that is not the recomputed e is a second encoding of the same
		// signature -- refused, as every CLI does.  Checked only once the
		// algebra holds: a wrong message or key changes e too, and stays an
		// ordinary "Verification FAILED".
		if eV.BigInt().Cmp(eStored) != 0 {
			die("verify", errors.New("signature challenge e is not the recomputed one (rejected: non-canonical signature)"))
		}
		// TODO #423: g^s depends on s mod ord(g), and g generates a proper
		// subgroup at n = 32 and 128, so s + ord(g) is a second encoding.
		if sInt.Cmp(GfGenOrder(n)) >= 0 {
			die("verify", errors.New("signature scalar s is not below the order of g (rejected: non-canonical signature)"))
		}
		fmt.Println("Signature OK")
		hkxExit(0)

	case "hpks-stern":
		n       := sternWireN(theirInts[2], "verify")
		sternDemoWarning(n)
		msg     := sternMsg(inBytes, n)

		_, sigInts, err := readPEMInts(*sig)
		if err != nil {
			die("verify", err)
		}
		sternSig, sternSigL, sigN, err := unpackSternSigAny(sigInts, "verify", "hpks-stern signature")
		if err != nil {
			die("verify", err)
		}
		if sternSigL != nil {
			requireRoundsFull(len(sternSigL.Rounds), sternFloor, "hpks-stern signature", "verify", cliMinSternRounds)
		} else {
			requireRoundsFull(len(sternSig.Rounds), sternFloor, "hpks-stern signature", "verify", cliMinSternRounds)
		}
		// TODO #383 stage 2: a signature of another width panicked in SternHash
		if sigN != n {
			die("verify", fmt.Errorf("signature n is %d, public key n is %d", sigN, n))
		}
		var ok bool
		if sternSigL != nil {
			ok = HpksSternLVerify(msg, sternSigL, sternLField(theirInts[1], n, "seed", "verify"),
				sternLField(theirInts[0], n, "syndrome", "verify"))
		} else {
			synInt := new(big.Int).SetBytes(theirInts[0])
			seed   := NewBitArray(n, new(big.Int).SetBytes(theirInts[1]))
			ok = HpksSternFVerify(msg, sternSig, seed, synInt)
		}
		if ok {
			fmt.Println("Signature OK")
			hkxExit(0)
		} else {
			fmt.Println("Verification FAILED")
			hkxExit(1)
		}

	case "hpks-xmss":
		root := alignBlob(theirInts[0], 32)
		_, sigInts, serr := readPEMInts(*sig)
		if serr != nil {
			die("verify", serr)
		}
		leafIdx := wireIntZ(sigInts[0], "XMSS leaf index", "verify")
		depth := bounded(wireInt(sigInts[3], "XMSS signature depth", "verify"),
			1, xmssMaxH, "XMSS signature depth", "verify")
		sig := &HpksXmssSig{
			LeafIdx:  leafIdx,
			WotsSig:  wotsBlobUnpack(sigInts[1]),
			AuthPath: make([][]byte, depth),
		}
		pathBlob := alignBlob(sigInts[2], depth*32)
		for i := 0; i < depth; i++ {
			sig.AuthPath[i] = pathBlob[i*32 : (i+1)*32]
		}
		if HpksXmssVerify(inBytes, sig, root) {
			fmt.Println("Signature OK")
			hkxExit(0)
		} else {
			fmt.Println("Verification FAILED")
			hkxExit(1)
		}

	case "hpks-wots":
		pk := wotsBlobUnpack(theirInts[0])
		_, sigInts, serr := readPEMInts(*sig)
		if serr != nil {
			die("verify", serr)
		}
		sigArr := wotsBlobUnpack(sigInts[0])
		if HpksWotsVerify(inBytes, sigArr, pk) {
			fmt.Println("Signature OK")
			hkxExit(0)
		} else {
			fmt.Println("Verification FAILED")
			hkxExit(1)
		}

	default:
		fmt.Fprintf(os.Stderr, "verify: unsupported algorithm %q\n", *algo)
		hkxExit(1)
	}
}

// ── encfile / decfile ────────────────────────────────────────────────────────
//
// Binary .hkx container format (HSKE-NL-A1 CTR-mode AEAD):
//   [0:4]         Magic "HKX1"
//   [4]           Algo byte: 0x01 = hske-nla1
//   [5:13]        Plaintext length (big-endian uint64)
//   [13:45]       Nonce N (32 bytes)
//   [45:45+m*32]  Ciphertext blocks (m = ⌈len/32⌉; last block zero-padded)
//   [45+m*32:]    Auth tag: HFSCX-256-MAC(mac_key, nonce‖len‖ciphertext)
//
// Keystream: ks_i = HskeNla1KsBlock(seed, base, i)
// MAC key:   HskeNla1MacKey(seed, base)  [domain-separated via inner ROL]
// MAC IV:    mac_key XOR Hfscx256IV
//
// Where: base = K XOR N_nonce;  seed = base.RotateLeft(32)

const (
	hkxMagic    = "HKX1"
	hkxAlgoNLA1 = byte(0x01)
	hkxHdrSize  = 4 + 1 + 8 + 32 // magic + algo + len8 + nonce32 = 45
	hkxBlock    = 32
	hkxMinSize  = hkxHdrSize + hkxBlock // 45 + 32-byte tag (0-byte plaintext)
)

func cmdEncfile(args []string) {
	fs := flag.NewFlagSet("encfile", flag.ContinueOnError)
	algo := fs.String("algo", "hske-nla1", "Encryption algorithm (hske-nla1)")
	key  := fs.String("key", "", "Session key file")
	in   := fs.String("in", "-", "Plaintext input file")
	out  := fs.String("out", "-", "Output .hkx file")
	parseArgs(fs, args)

	if *algo != "hske-nla1" {
		fmt.Fprintf(os.Stderr, "encfile: unsupported algorithm %q\n", *algo)
		hkxExit(1)
	}
	if *key == "" {
		fmt.Fprintln(os.Stderr, "encfile: --key required")
		hkxExit(1)
	}

	keyInt, nbits, err := loadKey(*key)
	if err != nil {
		die("encfile", err)
	}
	if nbits != 256 {
		fmt.Fprintf(os.Stderr, "encfile: key must be 256-bit; got %d-bit\n", nbits)
		hkxExit(1)
	}

	plaintext, err := readFile(*in)
	if err != nil {
		die("encfile", err)
	}
	ptLen := len(plaintext)
	n := 256

	K     := NewBitArray(n, keyInt)
	nonce := NewRandBitArray(n)
	base  := NewBitArray(n, new(big.Int).Xor(K.BigInt(), nonce.BigInt()))
	seed  := RnlKdfSeed(base) // ROL(base, n/8) XOR DC

	// Encrypt in hkxBlock-byte blocks (last block zero-padded if needed)
	nBlocks := (ptLen + hkxBlock - 1) / hkxBlock
	ctBuf   := make([]byte, nBlocks*hkxBlock)
	for i := 0; i < nBlocks; i++ {
		ks     := HskeNla1KsBlock(seed, base, uint32(i))
		ksBytes := ks.Bytes()
		off    := i * hkxBlock
		for j := 0; j < hkxBlock; j++ {
			pb := byte(0)
			if off+j < ptLen {
				pb = plaintext[off+j]
			}
			ctBuf[off+j] = pb ^ ksBytes[j]
		}
	}

	// MAC key (domain-separated from encryption by inner RotateLeft(64))
	macKey := HskeNla1MacKey(seed, base)
	ivConst := new(big.Int).SetBytes(Hfscx256IV[:])
	macIV  := NewBitArray(n, new(big.Int).Xor(macKey.BigInt(), ivConst))

	// Auth tag: HFSCX-256-MAC over nonce || plaintext_len || ciphertext
	nonceBytes := nonce.Bytes()
	lenBytes    := make([]byte, 8)
	binary.BigEndian.PutUint64(lenBytes, uint64(ptLen))
	macData := make([]byte, 0, len(nonceBytes)+8+len(ctBuf))
	macData  = append(macData, nonceBytes...)
	macData  = append(macData, lenBytes...)
	macData  = append(macData, ctBuf...)
	tag := Hfscx256(macData, macIV.Bytes())

	// Assemble .hkx output
	out_ := make([]byte, 0, hkxHdrSize+len(ctBuf)+hkxBlock)
	out_  = append(out_, []byte(hkxMagic)...)
	out_  = append(out_, hkxAlgoNLA1)
	out_  = append(out_, lenBytes...)
	out_  = append(out_, nonceBytes...)
	out_  = append(out_, ctBuf...)
	out_  = append(out_, tag...)

	if err := writeBytes(*out, out_); err != nil {
		die("encfile", err)
	}
}

func cmdDecfile(args []string) {
	fs := flag.NewFlagSet("decfile", flag.ContinueOnError)
	algo := fs.String("algo", "hske-nla1", "Decryption algorithm (hske-nla1)")
	key  := fs.String("key", "", "Session key file")
	in   := fs.String("in", "-", "Input .hkx file")
	out  := fs.String("out", "-", "Plaintext output file")
	parseArgs(fs, args)

	if *algo != "hske-nla1" {
		fmt.Fprintf(os.Stderr, "decfile: unsupported algorithm %q\n", *algo)
		hkxExit(1)
	}
	if *key == "" {
		fmt.Fprintln(os.Stderr, "decfile: --key required")
		hkxExit(1)
	}

	keyInt, nbits, err := loadKey(*key)
	if err != nil {
		die("decfile", err)
	}
	if nbits != 256 {
		fmt.Fprintf(os.Stderr, "decfile: key must be 256-bit; got %d-bit\n", nbits)
		hkxExit(1)
	}

	raw, err := readFile(*in)
	if err != nil {
		die("decfile", err)
	}

	// Validate header
	if len(raw) < hkxMinSize {
		fmt.Fprintln(os.Stderr, "decfile: file too short to be a valid .hkx container")
		hkxExit(1)
	}
	if string(raw[:4]) != hkxMagic {
		fmt.Fprintf(os.Stderr, "decfile: invalid magic %q (expected %q)\n", raw[:4], hkxMagic)
		hkxExit(1)
	}
	if raw[4] != hkxAlgoNLA1 {
		fmt.Fprintf(os.Stderr, "decfile: unsupported algo byte 0x%02x\n", raw[4])
		hkxExit(1)
	}

	// Bound the wire length by the file before converting it: a value past
	// 2^63 became a negative int and panicked the slice below (TODO #368).
	ptLen64  := binary.BigEndian.Uint64(raw[5:13])
	if ptLen64 > uint64(len(raw)) {
		fmt.Fprintln(os.Stderr, "decfile: file truncated (ciphertext blocks or auth tag missing)")
		hkxExit(1)
	}
	ptLen    := int(ptLen64)
	nonceBuf := raw[13:45]
	nBlocks  := (ptLen + hkxBlock - 1) / hkxBlock
	ctEnd    := hkxHdrSize + nBlocks*hkxBlock

	if len(raw) < ctEnd+hkxBlock {
		fmt.Fprintln(os.Stderr, "decfile: file truncated (ciphertext blocks or auth tag missing)")
		hkxExit(1)
	}
	// TODO #368: exactly one encoding per file -- nothing after the tag.
	if len(raw) > ctEnd+hkxBlock {
		fmt.Fprintf(os.Stderr, "decfile: %d bytes after the auth tag\n", len(raw)-ctEnd-hkxBlock)
		hkxExit(1)
	}

	ctBytes   := raw[hkxHdrSize:ctEnd]
	tagStored := raw[ctEnd : ctEnd+hkxBlock]

	n := 256
	K     := NewBitArray(n, keyInt)
	nonce := NewBitArray(n, new(big.Int).SetBytes(nonceBuf))
	base  := NewBitArray(n, new(big.Int).Xor(K.BigInt(), nonce.BigInt()))
	seed  := RnlKdfSeed(base) // ROL(base, n/8) XOR DC

	// Recompute MAC and verify before decrypting (verify-then-decrypt)
	macKey  := HskeNla1MacKey(seed, base)
	ivConst := new(big.Int).SetBytes(Hfscx256IV[:])
	macIV   := NewBitArray(n, new(big.Int).Xor(macKey.BigInt(), ivConst))
	lenBuf  := make([]byte, 8)
	binary.BigEndian.PutUint64(lenBuf, uint64(ptLen))
	macData := make([]byte, 0, len(nonceBuf)+8+len(ctBytes))
	macData  = append(macData, nonceBuf...)
	macData  = append(macData, lenBuf...)
	macData  = append(macData, ctBytes...)
	tagComputed := Hfscx256(macData, macIV.Bytes())

	if subtle.ConstantTimeCompare(tagStored, tagComputed) != 1 {
		fmt.Fprintln(os.Stderr, "decfile: authentication tag mismatch — file corrupt or wrong key")
		hkxExit(1)
	}

	// Decrypt and trim to exact plaintext length
	plaintext := make([]byte, nBlocks*hkxBlock)
	for i := 0; i < nBlocks; i++ {
		cBlk    := ctBytes[i*hkxBlock : (i+1)*hkxBlock]
		ks      := HskeNla1KsBlock(seed, base, uint32(i))
		ksBytes := ks.Bytes()
		off     := i * hkxBlock
		for j := 0; j < hkxBlock; j++ {
			plaintext[off+j] = cBlk[j] ^ ksBytes[j]
		}
	}

	if err := writeBytes(*out, plaintext[:ptLen]); err != nil {
		die("decfile", err)
	}
}

// ── fpe: retired name, refused (78.A is `twk --context`; TODO #443) ────────────────

// block32OK — TODO #377: twk maps exactly one 32-byte block, either tweak form.  Longer input
// used to be cut to its first 32 bytes (exit 0, nothing round-tripped), and
// shorter input went through big.Int.SetBytes, which pads on the LEFT where
// Python, C and Java pad on the right, so Go's ciphertext differed from theirs.
// Any other length is now refused rather than reshaped.
func block32OK(cmd string, data []byte) {
	if len(data) != 32 {
		fmt.Fprintf(os.Stderr, "%s: --in must be exactly 32 bytes (one block), got %d\n", cmd, len(data))
		hkxExit(1)
	}
}

// TODO #443: `fpe` was never format-preserving encryption -- no radix, no
// domain, 32 bytes to 32 raw bytes -- so it is renamed, not reimplemented.  The
// construction and its tags (0x20, 0x22 under --v3) are unchanged and now live
// under `twk --context`, so every ciphertext `fpe` ever wrote still decrypts.
// Refused rather than silently aliased: a script still calling `fpe` would
// otherwise never learn the name it should use.  Deliberately NOT a cmdXxx
// handler and not a FlagSet: it reads no flags, it only says where the
// subcommand went, whatever arguments follow it.
func fpeRenamed() {
	fmt.Fprintln(os.Stderr,
		"fpe: renamed to `twk --context STR` in v22.0.0 (TODO #443): it was never "+
			"format-preserving encryption in the SP 800-38G sense -- no radix, no domain, "+
			"32 bytes in and 32 raw bytes out.  The construction is unchanged, so "+
			"`twk --context STR` reproduces and decrypts every ciphertext `fpe` wrote "+
			"(pass --v3 if the original did); `fpe` with no --context is `twk --context \"\"`.")
	hkxExit(1)
}

// ── twk (78.B) ───────────────────────────────────────────────────────────────

// decRangeArg is THE numeric-flag parser (TODO #375, #380): a decimal integer
// in [lo, hi], digits only (no sign, space, 0x, _ or exponent), refused by name
// otherwise.  flag.Int took 0x10 as 16 and could not tell an explicit 0 from an
// omitted flag; every numeric flag is now an fs.String read through this, with
// the message the other three CLIs print.
func decRangeArg(s string, lo, hi uint64, cmd, flagName string) uint64 {
	ok := s != ""
	for i := 0; ok && i < len(s); i++ {
		ok = s[i] >= '0' && s[i] <= '9'
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if !ok || err != nil || v < lo || v > hi {
		fmt.Fprintf(os.Stderr, "%s: %s must be a decimal integer from %d to %d, got '%s'\n",
			cmd, flagName, lo, hi, s)
		hkxExit(1)
	}
	return v
}

// numFlag returns the named string flag through decRangeArg, or deflt when the
// flag was not given.
func numFlag(fs *flag.FlagSet, name string, val *string, lo, hi uint64, deflt int) int {
	if !isSet(fs, name) {
		return deflt
	}
	v := decRangeArg(*val, lo, hi, fs.Name(), "--"+name)
	// TODO #394: every caller's hi is far below 2^31, so this never fires; it
	// is the bound check that makes the int conversion visibly safe (CodeQL
	// go/incorrect-integer-conversion) on a 32-bit int too.
	if v > math.MaxInt32 {
		fmt.Fprintf(os.Stderr, "%s: --%s: internal error: bound %d exceeds int32\n",
			fs.Name(), name, hi)
		hkxExit(2)
	}
	return int(v)
}

func cmdTwk(args []string) {
	fs      := flag.NewFlagSet("twk", flag.ContinueOnError)
	keyPath := fs.String("key",     "",  "Session key PEM")
	ctx     := fs.String("context", "",  "Context string (tweak) of any length -- the former `fpe` (TODO #443)")
	sector  := fs.String("sector",  "0", "Sector number (decimal, 0 to 2^64-1)")
	bidx    := fs.String("bidx",    "0", "Block index within sector (decimal, 0 to 2^32-1)")
	in      := fs.String("in",      "-", "Input file (exactly 32 bytes)")
	out     := fs.String("out",     "-", "Output file")
	doEnc   := fs.Bool("encrypt",   false, "Encrypt")
	doDec   := fs.Bool("decrypt",   false, "Decrypt")
	v3      := fs.Bool("v3", false, "Use the NL-FSCX v3 round (TODO #255) "+
		"instead of v2.  Separate subkey domain; decrypt with --v3 too.")
	parseArgs(fs, args)

	// TODO #377: both mode flags used to encrypt; Python and Java refused.
	if *doEnc == *doDec {
		fmt.Fprintln(os.Stderr, "twk: exactly one of --encrypt or --decrypt required")
		hkxExit(1)
	}
	if *keyPath == "" {
		fmt.Fprintln(os.Stderr, "twk: --key required")
		hkxExit(1)
	}
	// TODO #443: --context is the former `fpe` tweak.  Its own tag (0x20, 0x22
	// under --v3) and its own derivation, so it is a DIFFERENT permutation from
	// the (sector, bidx) tweak -- which is why the two forms are refused
	// together rather than merged.  isSet, not a non-empty value: `--context ""`
	// is the former `fpe` with no --context, and must still take that path.
	ctxGiven := isSet(fs, "context")
	if ctxGiven && (isSet(fs, "sector") || isSet(fs, "bidx")) {
		fmt.Fprintln(os.Stderr,
			"twk: --context takes neither --sector nor --bidx (TODO #443): they are "+
				"separate tweak forms under separate tags, so no one value of the tweak "+
				"could serve both")
		hkxExit(1)
	}
	// TODO #375: the tweak is sector_be64 || bidx_be32.  fs.Uint then
	// uint32(*bidx) wrapped --bidx mod 2^32, so --bidx 4294967296 encrypted
	// under block 0's tweak; flag.Uint also read 0x10 as 16.
	sectorV := decRangeArg(*sector, 0, math.MaxUint64, "twk", "--sector")
	bidxU := decRangeArg(*bidx, 0, math.MaxUint32, "twk", "--bidx")
	if bidxU > math.MaxUint32 { // TODO #394: unreachable; states the bound at the conversion
		fmt.Fprintln(os.Stderr, "twk: --bidx: internal error: exceeds 2^32-1")
		hkxExit(2)
	}
	bidxV := uint32(bidxU)
	keyBig, keyBits, err := loadKey(*keyPath)
	if err != nil {
		die("twk", err)
	}
	sym256OK(keyBits, "twk", "key")
	K := NewBitArray(256, keyBig)

	data, err := readFile(*in)
	if err != nil {
		die("twk", err)
	}
	block32OK("twk", data)
	P := NewBitArray(256, new(big.Int).SetBytes(data))

	var R *BitArray
	switch {
	case ctxGiven && *doEnc && *v3:
		R = FpeV3Encrypt(P, K.Bytes(), []byte(*ctx))
	case ctxGiven && *doEnc:
		R = FpeEncrypt(P, K.Bytes(), []byte(*ctx))
	case ctxGiven && *v3:
		R = FpeV3Decrypt(P, K.Bytes(), []byte(*ctx))
	case ctxGiven:
		R = FpeDecrypt(P, K.Bytes(), []byte(*ctx))
	case *doEnc && *v3:
		R = TwkV3Encrypt(P, K.Bytes(), sectorV, bidxV)
	case *doEnc:
		R = TwkEncrypt(P, K.Bytes(), sectorV, bidxV)
	case *v3:
		R = TwkV3Decrypt(P, K.Bytes(), sectorV, bidxV)
	default:
		R = TwkDecrypt(P, K.Bytes(), sectorV, bidxV)
	}
	if err := writeBytes(*out, R.Bytes()); err != nil {
		die("twk", err)
	}
}

// ── oprf-blind / oprf-eval / oprf-unblind  (TODO #80) ────────────────────────

// oprfWire loads one of the OPRF's three artifacts (TODO #385): it checks the
// label, reads the width from item nIdx (32, 64, 128 or 256) and holds every
// other item to n bits.  The item count is already checked by readPEMInts.
func oprfWire(where, path, label, what string, nIdx int) ([]*big.Int, int) {
	got, ints, err := readPEMInts(path)
	if err != nil {
		die(where, err)
	}
	if got != label {
		fmt.Fprintf(os.Stderr, "%s: expected %s PEM, got %q\n", where, what, got)
		hkxExit(1)
	}
	if len(ints) <= nIdx {
		fmt.Fprintf(os.Stderr, "%s: malformed %s PEM\n", where, what)
		hkxExit(1)
	}
	n := gfWidth(wireInt(ints[nIdx], "n", label), label)
	vals := make([]*big.Int, nIdx)
	for i := 0; i < nIdx; i++ {
		vals[i] = new(big.Int).SetBytes(fitBytes(ints[i], n/8, "field", label))
	}
	return vals, n
}

// oprfDer writes the values at n/8 bytes each, then n, as one DER SEQUENCE.
func oprfDer(where string, n int, vals ...*big.Int) []byte {
	items := make([][]byte, 0, len(vals)+1)
	for _, v := range vals {
		d, e := derIntBig(v, n/8)
		if e != nil {
			fmt.Fprintf(os.Stderr, "%s: DER encode error\n", where)
			hkxExit(1)
		}
		items = append(items, d)
	}
	nDer, e := derIntSmall(n)
	if e != nil {
		fmt.Fprintf(os.Stderr, "%s: DER encode error\n", where)
		hkxExit(1)
	}
	seq, e := DerSeqEnc(append(items, nDer)...)
	if e != nil {
		die(where, e)
	}
	return seq
}

func cmdOprfBlind(args []string) {
	fs    := flag.NewFlagSet("oprf-blind", flag.ContinueOnError)
	inF   := fs.String("in", "", "Input bytes file (- for stdin)")
	bitsF := fs.Int("bits", 256, "GF(2^n) width: 32, 64, 128 or 256; the server key's n (TODO #385)")
	outF  := fs.String("out", "-", "Output OPRF CLIENT STATE PEM")
	parseArgs(fs, args)
	if *inF == "" {
		fmt.Fprintln(os.Stderr, "oprf-blind: --in required")
		hkxExit(1)
	}
	n := *bitsF
	switch n {
	case 32, 64, 128, 256:
	default:
		fmt.Fprintf(os.Stderr, "oprf-blind: --bits must be 32, 64, 128 or 256, got %d\n", n)
		hkxExit(1)
	}
	data, err := readFile(*inF)
	if err != nil {
		die("oprf-blind", err)
	}
	r, alpha, err := OprfBlind(data, n)
	if err != nil {
		die("oprf-blind", err)
	}
	if err := writeString(*outF, PemWrap(lblOprfState, oprfDer("oprf-blind", n, r, alpha))); err != nil {
		die("oprf-blind", err)
	}
}

func cmdOprfEval(args []string) {
	fs    := flag.NewFlagSet("oprf-eval", flag.ContinueOnError)
	keyF  := fs.String("key", "", "OPRF PRIVATE KEY PEM (server key)")
	inF   := fs.String("in", "", "OPRF CLIENT STATE PEM")
	outF  := fs.String("out", "-", "Output OPRF EVALUATION PEM")
	parseArgs(fs, args)
	checkKeyLabels("oprf-eval", fs) // TODO #366
	if *keyF == "" {
		fmt.Fprintln(os.Stderr, "oprf-eval: --key required")
		hkxExit(1)
	}
	if *inF == "" {
		fmt.Fprintln(os.Stderr, "oprf-eval: --in required")
		hkxExit(1)
	}
	/* Server key: SEQUENCE(INTEGER(k), INTEGER(n)) */
	kv, kn := oprfWire("oprf-eval", *keyF, lblOprfPriv, "OPRF PRIVATE KEY", 1)
	/* CLIENT STATE: SEQUENCE(INTEGER(r), INTEGER(alpha), INTEGER(n)) */
	sv, sn := oprfWire("oprf-eval", *inF, lblOprfState, "OPRF CLIENT STATE", 2)
	if sn != kn {
		fmt.Fprintf(os.Stderr, "oprf-eval: client state n is %d, key n is %d\n", sn, kn)
		hkxExit(1)
	}
	beta := OprfEval(sv[1], kv[0], kn)
	if err := writeString(*outF, PemWrap(lblOprfEval, oprfDer("oprf-eval", kn, beta))); err != nil {
		die("oprf-eval", err)
	}
}

func cmdOprfUnblind(args []string) {
	fs     := flag.NewFlagSet("oprf-unblind", flag.ContinueOnError)
	stateF := fs.String("state", "", "OPRF CLIENT STATE PEM")
	evalF  := fs.String("eval",  "", "OPRF EVALUATION PEM")
	outF   := fs.String("out", "-", "Output PRF hex")
	parseArgs(fs, args)
	if *stateF == "" {
		fmt.Fprintln(os.Stderr, "oprf-unblind: --state required")
		hkxExit(1)
	}
	if *evalF == "" {
		fmt.Fprintln(os.Stderr, "oprf-unblind: --eval required")
		hkxExit(1)
	}
	sv, sn := oprfWire("oprf-unblind", *stateF, lblOprfState, "OPRF CLIENT STATE", 2)
	ev, en := oprfWire("oprf-unblind", *evalF, lblOprfEval, "OPRF EVALUATION", 1)
	if en != sn {
		fmt.Fprintf(os.Stderr, "oprf-unblind: evaluation n is %d, client state n is %d\n", en, sn)
		hkxExit(1)
	}
	F := OprfUnblind(ev[0], sv[0], sn)
	hex := fmt.Sprintf("%0*x\n", sn/4, F)
	if err := writeString(*outF, hex); err != nil {
		die("oprf-unblind", err)
	}
}

func cmdPakeRegister(args []string) {
	fs    := flag.NewFlagSet("pake-register", flag.ContinueOnError)
	keyF  := fs.String("key",      "", "OPRF PRIVATE KEY PEM (server key)")
	pwF   := fs.String("password", "", "Password to register (required, non-empty)")
	pwFileF := fs.String("password-file", "", "Read the password from FILE (- = stdin), off the command line (TODO #396)")
	outF  := fs.String("out",      "-", "Output PAKE RECORD PEM")
	parseArgs(fs, args)
	resolveSecret(fs, "pake-register", "password", pwFileF, *keyF == "-")
	checkKeyLabels("pake-register", fs) // TODO #366
	if *keyF == "" {
		fmt.Fprintln(os.Stderr, "pake-register: --key required")
		hkxExit(1)
	}
	// TODO #376: a record is never written under a password nobody chose.
	// Before #376 an omitted or empty --password registered "demo-password".
	// TODO #467/#469: omitted, it is asked for on a terminal, twice, as in the
	// Python CLI; off a terminal it is still required.
	if !isSet(fs, "password") {
		if !isTerminal(os.Stdin) {
			fmt.Fprintf(os.Stderr, msgSecretRequired+"\n", "pake-register", "--password")
			hkxExit(1)
		}
		*pwF = promptSecret("pake-register", "password", true)
	}
	if *pwF == "" {
		fmt.Fprintln(os.Stderr, "pake-register: --password must not be empty")
		hkxExit(1)
	}
	kv, kn := oprfWire("pake-register", *keyF, lblOprfPriv, "OPRF PRIVATE KEY", 1)
	oprfKey := kv[0]
	pw := []byte(*pwF)
	rec, err := HpakeRegister(pw, oprfKey, kn)
	if err != nil { die("pake-register", err) }

	/* Encode: SEQUENCE(INTEGER(salt,32), INTEGER(B,4), INTEGER(y,4)) */
	saltDer, e1 := DerIntEnc(rec.Salt[:])
	bBuf := []byte{byte(rec.B >> 24), byte(rec.B >> 16), byte(rec.B >> 8), byte(rec.B)}
	yBuf := []byte{byte(rec.Y >> 24), byte(rec.Y >> 16), byte(rec.Y >> 8), byte(rec.Y)}
	bDer, e2 := DerIntEnc(bBuf)
	yDer, e3 := DerIntEnc(yBuf)
	if e1 != nil || e2 != nil || e3 != nil {
		fmt.Fprintln(os.Stderr, "pake-register: DER encode error")
		hkxExit(1)
	}
	seq, err := DerSeqEnc(saltDer, bDer, yDer)
	if err != nil { die("pake-register", err) }
	if err := writeString(*outF, PemWrap(lblPakeRecord, seq)); err != nil {
		die("pake-register", err)
	}
}

func cmdPakeDemo(args []string) {
	fs   := flag.NewFlagSet("pake-demo", flag.ContinueOnError)
	keyF := fs.String("key",      "", "OPRF PRIVATE KEY PEM (server key)")
	pwF  := fs.String("password", "demo-password", "Password")
	pwFileF := fs.String("password-file", "", "Read the password from FILE (- = stdin), off the command line (TODO #396)")
	parseArgs(fs, args)
	resolveSecret(fs, "pake-demo", "password", pwFileF, *keyF == "-")
	checkKeyLabels("pake-demo", fs) // TODO #366
	if *keyF == "" {
		fmt.Fprintln(os.Stderr, "pake-demo: --key required")
		hkxExit(1)
	}
	// TODO #376: omitted, the demo uses "demo-password"; given, it must be one.
	if *pwF == "" {
		fmt.Fprintln(os.Stderr, "pake-demo: --password must not be empty")
		hkxExit(1)
	}
	kv, kn := oprfWire("pake-demo", *keyF, lblOprfPriv, "OPRF PRIVATE KEY", 1)
	oprfKey := kv[0]
	pw := []byte(*pwF)

	rec, err := HpakeRegister(pw, oprfKey, kn)
	if err != nil { die("pake-demo", err) }

	sk, err := HpakeLoginDemo(rec, pw, oprfKey, kn)
	if err != nil { die("pake-demo", err) }
	if sk != nil {
		fmt.Printf("- aPAKE login succeeded; session key: %x\n", sk)
	} else {
		fmt.Fprintln(os.Stderr, "+ aPAKE login failed!")
		hkxExit(1)
	}
	skBad, _ := HpakeLoginDemo(rec, []byte("wrong-password"), oprfKey, kn)
	if skBad == nil {
		fmt.Println("- aPAKE correctly rejects wrong password")
	} else {
		fmt.Println("+ aPAKE accepted wrong password! (security failure)")
		hkxExit(1)
	}
}

// ── main ─────────────────────────────────────────────────────────────────────

// errWeakV2Key is returned when an NL-FSCX v2 key falls in the short-arc weak-key
// class arc(delta(K)) <= n/4 (SecurityProofs-10.md 11.81, TODO #168, #354).
var errWeakV2Key = errors.New(
	"NL-FSCX v2 weak key - the set bits of delta(K) lie in a cyclic arc of at " +
		"most n/4 bits (this includes delta(K) = 0 and 2^(n-1), which make the " +
		"permutation GF(2)-affine); use a uniformly random key " +
		"(SecurityProofs-10.md 11.81, TODO #168, #354)")

func die(prefix string, err error) {
	fmt.Fprintln(os.Stderr, prefix+":", err)
	hkxExit(1)
}

// cliMinVerifyRounds is the verifier's round-count floor (TODO #364).  The
// round count travels in the artifact (TODO #236), so a verifier taking it from
// there let the SIGNER choose the verifier's soundness: one Stern-F or
// ZKBoo-(2,3) round can be answered without the witness for two of its three
// challenges, and under Fiat-Shamir a forger grinds the commitment until the
// challenge is one of those.  219 is the 128-bit count ((2/3)^219 < 2^-128);
// `verify` / `cred-verify --min-rounds N` lowers it.
const cliMinVerifyRounds = 219 // == ZkpNlProdRounds: nl-zkboo / nl-zkbpp / the HCRED proof

// cliMinSternRounds: hpks-stern, hpks-ring and the HCRED credential grind
// SternGrindBits bits (TODO #500), so 206 rounds reach the same 128 bits.
const cliMinSternRounds = 206 // == SdfProductionRounds

func requireRounds(rounds, floor int, what, cmd string) {
	requireRoundsFull(rounds, floor, what, cmd, cliMinVerifyRounds)
}

// requireRoundsFull: full is the round count that is 128-bit soundness for
// this artifact.
func requireRoundsFull(rounds, floor int, what, cmd string, full int) {
	if rounds >= floor {
		return
	}
	fmt.Fprintf(os.Stderr, "%s: %s declares %d rounds, below the --min-rounds floor of %d "+
		"(%d = 128-bit Fiat-Shamir soundness); pass --min-rounds %d to accept it anyway\n",
		cmd, what, rounds, floor, full, rounds)
	hkxExit(1)
}

// digestValue validates --digest's value set in one place (TODO #269).
//
// Every call site tests `*digest == "hfscx-256"` and falls through to the
// raw-message path otherwise, so an unrecognised value used to be accepted
// SILENTLY and signed the message unhashed -- `--digest hfscx256`, one missing
// hyphen, produced a raw signature while reporting success. That is fail-OPEN on
// the weaker branch, and TODO #267's flag matrix cannot see it: the matrix knows
// only that the flag exists. Python rejects via argparse choices= and Java by
// name; this makes Go agree. `none` is normalised to "" so the call sites are
// unchanged.
//
// TODO #365: an absent --digest means hfscx-256.  The old default, none,
// padded/truncated the message to the key width, so a signature on one file
// verified for every file sharing its first 32 bytes.  The flags are declared
// with "" so that this function, not four declarations, owns the default.
func digestValue(cmd string, digest *string) {
	if *digest == "" {
		*digest = "hfscx-256"
		return
	}
	if *digest == "none" {
		*digest = ""
		return
	}
	if *digest != "" && *digest != "hfscx-256" {
		fmt.Fprintf(os.Stderr, "%s: unsupported --digest %q (choices: none, hfscx-256)\n", cmd, *digest)
		hkxExit(1)
	}
}

// usage prints the generated synopsis -- every subcommand, the flags its
// handler reads and its --algo tags -- and then the notes a synopsis cannot
// carry.  Only the notes are hand-written, so the list cannot drift from
// dispatch again (TODO #339).
func usage(w io.Writer) {
	// One header form in the C, Go and Java CLIs, naming the program (TODO #472).
	fmt.Fprint(w, "Usage: herradura_go <command> [options]\n")
	fmt.Fprint(w, "       herradura_go shell   (or no arguments, on a terminal: the interactive shell)\n\n")
	fmt.Fprint(w, helpSynopsis)
	fmt.Fprint(w, `
Notes:
  kex --algo hkex-rnl is 2-round: Bob responds first (--their alice_pub.pem),
      then Alice completes with Bob's response PEM.
  kex --algo hybrid-rnl-stern: --their-kem FILE (Bob step) | --our-kem FILE (Alice step)
  kex --kdf none|hfscx-256|sp800227: both sides must pass the same value;
      sp800227 (hkex-rnl only) binds the whole public transcript (SP 800-227).
  sign/verify --algo hpks-ring --ring p0_pub.pem,p1_pub.pem,... : code-based ring signature
  sign --algo hpks-wots is ONE-TIME: a WOTS key may sign exactly once.
  encfile/decfile: hske-nla1 only (stream CTR-AEAD); decfile exits non-zero on auth failure.
  twk has TWO tweak forms, refused together: --context CTX (78.A, tag 0x20) and
       --sector N --bidx N (78.B, tag 0x21), two different permutations.
       --context was the fpe subcommand until v22.0.0 (TODO #443), which is
       refused by name now; the construction did not change, so --context
       reproduces and decrypts every ciphertext fpe wrote.  It is NOT
       format-preserving in the FF1/FF3-1 sense: no radix, no domain --
       32 bytes in, 32 raw bytes out. See SECURITY.md.
  PEM output goes to stdout when --out is '-', or is omitted where it is optional.
`)
}

// TODO #366: which key labels each (subcommand, --algo, key flag) accepts.  The
// table is generated from spec/generate_spec.py's KEY_LABEL_SITES, which holds
// the reasoning; C, Python and Java carry the same rows.
type keySite struct {
	cmd, algo, flag, tags string
	labels                []string
}

// BEGIN GENERATED key-label table (spec/generate_spec.py, TODO #366) -- DO NOT EDIT.
var keySites = []keySite{
	{"kex", "hkex-gf", "--our", "hkex-gf, hpks, hpks-nl, hpke, hpke-nl", []string{"HERRADURA HKEX-GF PRIVATE KEY", "HERRADURA HPKS PRIVATE KEY", "HERRADURA HPKS-NL PRIVATE KEY", "HERRADURA HPKE PRIVATE KEY", "HERRADURA HPKE-NL PRIVATE KEY"}},
	{"kex", "hkex-gf", "--their", "hkex-gf, hpks, hpks-nl, hpke, hpke-nl", []string{"HERRADURA HKEX-GF PUBLIC KEY", "HERRADURA HPKS PUBLIC KEY", "HERRADURA HPKS-NL PUBLIC KEY", "HERRADURA HPKE PUBLIC KEY", "HERRADURA HPKE-NL PUBLIC KEY"}},
	{"kex", "hkex-rnl", "--our", "hkex-rnl", []string{"HERRADURA HKEX-RNL PRIVATE KEY"}},
	{"kex", "hkex-rnl", "--their", "hkex-rnl", []string{"HERRADURA HKEX-RNL PUBLIC KEY"}},
	{"kex", "hybrid-rnl-stern", "--our", "hkex-rnl", []string{"HERRADURA HKEX-RNL PRIVATE KEY"}},
	{"kex", "hybrid-rnl-stern", "--their", "hkex-rnl", []string{"HERRADURA HKEX-RNL PUBLIC KEY"}},
	{"kex", "hybrid-rnl-stern", "--our-kem", "hpke-stern-kem", []string{"HERRADURA HPKE-STERN-KEM PRIVATE KEY"}},
	{"kex", "hybrid-rnl-stern", "--their-kem", "hpke-stern-kem", []string{"HERRADURA HPKE-STERN-KEM PUBLIC KEY"}},
	{"enc", "hpke", "--pubkey", "hkex-gf, hpks, hpks-nl, hpke, hpke-nl", []string{"HERRADURA HKEX-GF PUBLIC KEY", "HERRADURA HPKS PUBLIC KEY", "HERRADURA HPKS-NL PUBLIC KEY", "HERRADURA HPKE PUBLIC KEY", "HERRADURA HPKE-NL PUBLIC KEY"}},
	{"dec", "hpke", "--key", "hkex-gf, hpks, hpks-nl, hpke, hpke-nl", []string{"HERRADURA HKEX-GF PRIVATE KEY", "HERRADURA HPKS PRIVATE KEY", "HERRADURA HPKS-NL PRIVATE KEY", "HERRADURA HPKE PRIVATE KEY", "HERRADURA HPKE-NL PRIVATE KEY"}},
	{"enc", "hpke-nl", "--pubkey", "hkex-gf, hpks, hpks-nl, hpke, hpke-nl", []string{"HERRADURA HKEX-GF PUBLIC KEY", "HERRADURA HPKS PUBLIC KEY", "HERRADURA HPKS-NL PUBLIC KEY", "HERRADURA HPKE PUBLIC KEY", "HERRADURA HPKE-NL PUBLIC KEY"}},
	{"dec", "hpke-nl", "--key", "hkex-gf, hpks, hpks-nl, hpke, hpke-nl", []string{"HERRADURA HKEX-GF PRIVATE KEY", "HERRADURA HPKS PRIVATE KEY", "HERRADURA HPKS-NL PRIVATE KEY", "HERRADURA HPKE PRIVATE KEY", "HERRADURA HPKE-NL PRIVATE KEY"}},
	{"enc", "hpke-nl3", "--pubkey", "hpke-nl3", []string{"HERRADURA HPKE-NL3 PUBLIC KEY"}},
	{"dec", "hpke-nl3", "--key", "hpke-nl3", []string{"HERRADURA HPKE-NL3 PRIVATE KEY"}},
	{"enc", "hpke-stern-kem", "--pubkey", "hpke-stern-kem", []string{"HERRADURA HPKE-STERN-KEM PUBLIC KEY"}},
	{"dec", "hpke-stern-kem", "--key", "hpke-stern-kem", []string{"HERRADURA HPKE-STERN-KEM PRIVATE KEY"}},
	{"enc", "hpke-rnl-kem", "--pubkey", "hpke-rnl-kem", []string{"HERRADURA HPKE-RNL-KEM PUBLIC KEY"}},
	{"dec", "hpke-rnl-kem", "--key", "hpke-rnl-kem", []string{"HERRADURA HPKE-RNL-KEM PRIVATE KEY"}},
	{"sign", "hpks", "--key", "hkex-gf, hpks, hpks-nl, hpke, hpke-nl", []string{"HERRADURA HKEX-GF PRIVATE KEY", "HERRADURA HPKS PRIVATE KEY", "HERRADURA HPKS-NL PRIVATE KEY", "HERRADURA HPKE PRIVATE KEY", "HERRADURA HPKE-NL PRIVATE KEY"}},
	{"verify", "hpks", "--pubkey", "hkex-gf, hpks, hpks-nl, hpke, hpke-nl", []string{"HERRADURA HKEX-GF PUBLIC KEY", "HERRADURA HPKS PUBLIC KEY", "HERRADURA HPKS-NL PUBLIC KEY", "HERRADURA HPKE PUBLIC KEY", "HERRADURA HPKE-NL PUBLIC KEY"}},
	{"sign", "hpks-nl", "--key", "hkex-gf, hpks, hpks-nl, hpke, hpke-nl", []string{"HERRADURA HKEX-GF PRIVATE KEY", "HERRADURA HPKS PRIVATE KEY", "HERRADURA HPKS-NL PRIVATE KEY", "HERRADURA HPKE PRIVATE KEY", "HERRADURA HPKE-NL PRIVATE KEY"}},
	{"verify", "hpks-nl", "--pubkey", "hkex-gf, hpks, hpks-nl, hpke, hpke-nl", []string{"HERRADURA HKEX-GF PUBLIC KEY", "HERRADURA HPKS PUBLIC KEY", "HERRADURA HPKS-NL PUBLIC KEY", "HERRADURA HPKE PUBLIC KEY", "HERRADURA HPKE-NL PUBLIC KEY"}},
	{"sign", "hpks-stern", "--key", "hpks-stern, hpke-stern", []string{"HERRADURA HPKS-STERN PRIVATE KEY", "HERRADURA HPKE-STERN PRIVATE KEY"}},
	{"verify", "hpks-stern", "--pubkey", "hpks-stern, hpke-stern", []string{"HERRADURA HPKS-STERN PUBLIC KEY", "HERRADURA HPKE-STERN PUBLIC KEY"}},
	{"sign", "hpks-ring", "--key", "hpks-stern, hpke-stern", []string{"HERRADURA HPKS-STERN PRIVATE KEY", "HERRADURA HPKE-STERN PRIVATE KEY"}},
	{"verify", "hpks-ring", "--ring", "hpks-stern, hpke-stern", []string{"HERRADURA HPKS-STERN PUBLIC KEY", "HERRADURA HPKE-STERN PUBLIC KEY"}},
	{"sign", "rnl-sigma", "--key", "hkex-rnl", []string{"HERRADURA HKEX-RNL PRIVATE KEY"}},
	{"verify", "rnl-sigma", "--pubkey", "hkex-rnl", []string{"HERRADURA HKEX-RNL PUBLIC KEY"}},
	{"sign", "nl-zkboo", "--key", "hpks-zkp-nl", []string{"HERRADURA ZKP-NL PRIVATE KEY"}},
	{"verify", "nl-zkboo", "--pubkey", "hpks-zkp-nl", []string{"HERRADURA ZKP-NL PUBLIC KEY"}},
	{"sign", "nl-zkbpp", "--key", "hpks-zkp-nl", []string{"HERRADURA ZKP-NL PRIVATE KEY"}},
	{"verify", "nl-zkbpp", "--pubkey", "hpks-zkp-nl", []string{"HERRADURA ZKP-NL PUBLIC KEY"}},
	{"sign", "hpks-xmss", "--key", "hpks-xmss", []string{"HERRADURA HPKS-XMSS PRIVATE KEY"}},
	{"verify", "hpks-xmss", "--pubkey", "hpks-xmss", []string{"HERRADURA HPKS-XMSS PUBLIC KEY"}},
	{"sign", "hpks-wots", "--key", "hpks-wots", []string{"HERRADURA HPKS-WOTS PRIVATE KEY"}},
	{"verify", "hpks-wots", "--pubkey", "hpks-wots", []string{"HERRADURA HPKS-WOTS PUBLIC KEY"}},
	{"verify", "hpks-t", "--pubkey", "hpks, hpks-nl", []string{"HERRADURA HPKS PUBLIC KEY", "HERRADURA HPKS-NL PUBLIC KEY"}},
	{"threshold-commit", "", "--key", "hpks, hpks-nl", []string{"HERRADURA HPKS PRIVATE KEY", "HERRADURA HPKS-NL PRIVATE KEY"}},
	{"threshold-respond", "", "--key", "hpks, hpks-nl", []string{"HERRADURA HPKS PRIVATE KEY", "HERRADURA HPKS-NL PRIVATE KEY"}},
	{"oprf-eval", "", "--key", "oprf", []string{"HERRADURA OPRF PRIVATE KEY"}},
	{"pake-register", "", "--key", "oprf", []string{"HERRADURA OPRF PRIVATE KEY"}},
	{"pake-demo", "", "--key", "oprf", []string{"HERRADURA OPRF PRIVATE KEY"}},
	{"cred-issue", "", "--our", "hpks-stern, hpke-stern", []string{"HERRADURA HPKS-STERN PRIVATE KEY", "HERRADURA HPKE-STERN PRIVATE KEY"}},
	{"cred-issue", "", "--in", "hcred", []string{"HERRADURA HCRED PUBLIC KEY", "HERRADURA HCRED PRIVATE KEY"}},
	{"cred-prove", "", "--in", "hcred", []string{"HERRADURA HCRED PRIVATE KEY"}},
	{"cred-verify", "", "--pubkey", "hcred", []string{"HERRADURA HCRED PUBLIC KEY", "HERRADURA HCRED PRIVATE KEY"}},
	{"cred-verify", "", "--issuer", "hpks-stern, hpke-stern", []string{"HERRADURA HPKS-STERN PUBLIC KEY", "HERRADURA HPKE-STERN PUBLIC KEY"}},
}

// TODO #367: DER INTEGER items each DER-SEQUENCE label carries (min, max).
var derItems = map[string][2]int{
	"HERRADURA CIPHERTEXT": {3, 6},
	"HERRADURA DIGEST": {1, 1},
	"HERRADURA ENCRYPTED PRIVATE KEY": {6, 6},
	"HERRADURA HCRED CREDENTIAL": {5, 6},
	"HERRADURA HDRBG STATE": {2, 2},
	"HERRADURA HKEX-GF PRIVATE KEY": {3, 3},
	"HERRADURA HKEX-GF PUBLIC KEY": {2, 2},
	"HERRADURA HKEX-RNL PRIVATE KEY": {3, 4},
	"HERRADURA HKEX-RNL PUBLIC KEY": {3, 4},
	"HERRADURA HKEX-RNL RESPONSE": {5, 6},
	"HERRADURA HPKE PRIVATE KEY": {3, 3},
	"HERRADURA HPKE PUBLIC KEY": {2, 2},
	"HERRADURA HPKE-NL PRIVATE KEY": {3, 3},
	"HERRADURA HPKE-NL PUBLIC KEY": {2, 2},
	"HERRADURA HPKE-NL3 PRIVATE KEY": {3, 3},
	"HERRADURA HPKE-NL3 PUBLIC KEY": {2, 2},
	"HERRADURA HPKE-RNL-KEM CIPHERTEXT": {3, 3},
	"HERRADURA HPKE-RNL-KEM PRIVATE KEY": {2, 2},
	"HERRADURA HPKE-RNL-KEM PUBLIC KEY": {2, 2},
	"HERRADURA HPKE-STERN PRIVATE KEY": {3, 3},
	"HERRADURA HPKE-STERN PUBLIC KEY": {3, 3},
	"HERRADURA HPKE-STERN-KEM PRIVATE KEY": {6, 6},
	"HERRADURA HPKE-STERN-KEM PUBLIC KEY": {2, 2},
	"HERRADURA HPKS PRIVATE KEY": {3, 3},
	"HERRADURA HPKS PUBLIC KEY": {2, 2},
	"HERRADURA HPKS-NL PRIVATE KEY": {3, 3},
	"HERRADURA HPKS-NL PUBLIC KEY": {2, 2},
	"HERRADURA HPKS-RING-V2 SIGNATURE": {5, 6},
	"HERRADURA HPKS-STERN PRIVATE KEY": {3, 3},
	"HERRADURA HPKS-STERN PUBLIC KEY": {3, 3},
	"HERRADURA HPKS-WOTS PRIVATE KEY": {2, 2},
	"HERRADURA HPKS-WOTS PUBLIC KEY": {2, 2},
	"HERRADURA HPKS-WOTS SIGNATURE": {2, 2},
	"HERRADURA HPKS-XMSS PRIVATE KEY": {4, 4},
	"HERRADURA HPKS-XMSS PUBLIC KEY": {2, 2},
	"HERRADURA HPKS-XMSS SIGNATURE": {5, 5},
	"HERRADURA HPKST AGGREGATE": {4, 4},
	"HERRADURA HPKST COMMITMENT": {4, 4},
	"HERRADURA HPKST NONCE": {3, 3},
	"HERRADURA HPKST PARTIAL": {2, 2},
	"HERRADURA HPKST SIGNATURE": {4, 4},
	"HERRADURA HYBRID-RNL-STERN RESPONSE": {9, 9},
	"HERRADURA OPRF CLIENT STATE": {3, 3},
	"HERRADURA OPRF EVALUATION": {2, 2},
	"HERRADURA OPRF PRIVATE KEY": {2, 2},
	"HERRADURA PAKE RECORD": {3, 3},
	"HERRADURA SESSION KEY": {2, 2},
	"HERRADURA SIGNATURE": {4, 6},
}

// TODO #372 / #373: per DER-SEQUENCE label, each field's width cap
// (significant bytes), its encoding (exactly its width, or minimal) and the
// value rules.  ew[k] is field k's encoded width, lz[k] 1 when it starts with
// a 0x00 the sign does not need, 2 with a sign byte.  Returns the refusal, or "".
func derFieldCheck(label string, v [][]byte, ew []int, lz []uint8) string {
	n := len(v)
	L := func(k int) int64 {
		b := v[k]
		for len(b) > 0 && b[0] == 0 {
			b = b[1:]
		}
		return int64(len(b))
	}
	F := func(k int) int64 {
		if L(k) > 6 {
			return -1
		}
		var x int64
		for _, c := range v[k] {
			x = x<<8 | int64(c)
		}
		return x
	}
	_ = F
	switch label {
	case "HERRADURA HKEX-GF PRIVATE KEY":
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(2)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(2)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HKEX-GF PUBLIC KEY":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			return ""
		}
	case "HERRADURA HPKS PRIVATE KEY":
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(2)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(2)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HPKS PUBLIC KEY":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			return ""
		}
	case "HERRADURA HPKS-NL PRIVATE KEY":
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(2)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(2)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HPKS-NL PUBLIC KEY":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			return ""
		}
	case "HERRADURA HPKE PRIVATE KEY":
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(2)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(2)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HPKE PUBLIC KEY":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			return ""
		}
	case "HERRADURA HPKE-NL PRIVATE KEY":
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(2)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(2)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HPKE-NL PUBLIC KEY":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			return ""
		}
	case "HERRADURA HPKE-NL3 PRIVATE KEY":
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(2)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(2)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HPKE-NL3 PUBLIC KEY":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			return ""
		}
	case "HERRADURA HKEX-RNL PRIVATE KEY":
		if n >= 3 && n <= 4 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(32); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(F(2) * 4); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2) * 4); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(32); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			if c := int64(F(2) * 4); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2) * 4); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if e := hkxRuleCoef(label, 0, v[0], 4, int64(F(2)), 65537, true); e != "" {
				return e
			}
			if e := hkxRuleCoef(label, 1, v[1], 4, int64(F(2)), 65537, false); e != "" {
				return e
			}
			return ""
		}
	case "HERRADURA HKEX-RNL PUBLIC KEY":
		if n >= 3 && n <= 4 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(32); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(F(2) * 2); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2) * 4); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(32); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			if c := int64(F(2) * 2); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2) * 4); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if e := hkxRuleCoef(label, 0, v[0], 2, int64(F(2)), 4096, false); e != "" {
				return e
			}
			if e := hkxRuleCoef(label, 1, v[1], 4, int64(F(2)), 65537, false); e != "" {
				return e
			}
			return ""
		}
	case "HERRADURA HKEX-RNL RESPONSE":
		if n >= 5 && n <= 6 {
			if c := int64(32); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(2); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(2); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if c := int64(32); n > 5 && L(5) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 5, L(5), c)
			}
			if c := int64(F(3) * 2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(3)/8); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 3 && lz[3] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 3)
			}
			if n > 4 && lz[4] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 4)
			}
			if c := int64(32); n > 5 && !(int64(ew[5]) == c || (lz[5] == 2 && int64(ew[5])+1 == c) || (c == 0 && ew[5] == 1 && L(5) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 5, ew[5], c)
			}
			if c := int64(F(3) * 2); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64(F(3)/8); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			if e := hkxRuleCoef(label, 1, v[1], 2, int64(F(3)), 4096, false); e != "" {
				return e
			}
			if e := hkxRuleEquals(label, 4, F(4), int64(F(3)/2)); e != "" {
				return e
			}
			return ""
		}
	case "HERRADURA HYBRID-RNL-STERN RESPONSE":
		if n >= 9 && n <= 9 {
			if c := int64(32); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(2); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(2); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if c := int64(32); n > 5 && L(5) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 5, L(5), c)
			}
			if c := int64(32); n > 7 && L(7) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 7, L(7), c)
			}
			if c := int64(2); n > 8 && L(8) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 8, L(8), c)
			}
			if c := int64(F(3) * 2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(3)/8); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64((F(8) + 7)/8); n > 6 && L(6) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 6, L(6), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 3 && lz[3] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 3)
			}
			if n > 4 && lz[4] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 4)
			}
			if c := int64(32); n > 5 && !(int64(ew[5]) == c || (lz[5] == 2 && int64(ew[5])+1 == c) || (c == 0 && ew[5] == 1 && L(5) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 5, ew[5], c)
			}
			if c := int64(32); n > 7 && !(int64(ew[7]) == c || (lz[7] == 2 && int64(ew[7])+1 == c) || (c == 0 && ew[7] == 1 && L(7) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 7, ew[7], c)
			}
			if n > 8 && lz[8] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 8)
			}
			if c := int64(F(3) * 2); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64(F(3)/8); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			if c := int64((F(8) + 7)/8); n > 6 && !(int64(ew[6]) == c || (lz[6] == 2 && int64(ew[6])+1 == c) || (c == 0 && ew[6] == 1 && L(6) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 6, ew[6], c)
			}
			if e := hkxRuleCoef(label, 1, v[1], 2, int64(F(3)), 4096, false); e != "" {
				return e
			}
			if e := hkxRuleEquals(label, 4, F(4), int64(F(3)/2)); e != "" {
				return e
			}
			if e := hkxRuleBits(label, 6, v[6], int64(F(8)), false); e != "" {
				return e
			}
			return ""
		}
	case "HERRADURA HPKS-STERN PRIVATE KEY":
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(2)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(2)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HPKS-STERN PUBLIC KEY":
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(2)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(2)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HPKE-STERN PRIVATE KEY":
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(2)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(2)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HPKE-STERN PUBLIC KEY":
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(2)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(2)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HPKE-STERN-KEM PRIVATE KEY":
		if n >= 6 && n <= 6 {
			if c := int64(2); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if c := int64(2); n > 5 && L(5) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 5, L(5), c)
			}
			if c := int64((F(4) + 7)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64((F(4) + 7)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(5) * 2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(5) * 2); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if n > 4 && lz[4] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 4)
			}
			if n > 5 && lz[5] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 5)
			}
			if c := int64((F(4) + 7)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64((F(4) + 7)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64(F(5) * 2); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			if c := int64(F(5) * 2); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			if e := hkxRuleSupport(label, 2, v[2], int64(F(5)), int64(F(4))); e != "" {
				return e
			}
			if e := hkxRuleSupport(label, 3, v[3], int64(F(5)), int64(F(4))); e != "" {
				return e
			}
			if e := hkxRuleLePolyOf(label, 0, v[0], 2, v[2], int64(F(5)), int64(F(4))); e != "" {
				return e
			}
			if e := hkxRuleLePolyOf(label, 1, v[1], 3, v[3], int64(F(5)), int64(F(4))); e != "" {
				return e
			}
			return ""
		}
	case "HERRADURA HPKE-STERN-KEM PUBLIC KEY":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64((F(1) + 7)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64((F(1) + 7)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if e := hkxRuleBits(label, 0, v[0], int64(F(1)), true); e != "" {
				return e
			}
			return ""
		}
	case "HERRADURA HPKE-RNL-KEM PRIVATE KEY":
		if n >= 2 && n <= 2 {
			if c := int64(32); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(32); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(32); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(32); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HPKE-RNL-KEM PUBLIC KEY":
		if n >= 2 && n <= 2 {
			if c := int64(32); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(1280); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(32); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(1280); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HPKE-RNL-KEM CIPHERTEXT":
		if n >= 3 && n <= 3 {
			if c := int64(1280); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(96); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(32); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(1280); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(96); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64(32); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			return ""
		}
	case "HERRADURA HPKS-WOTS PRIVATE KEY":
		if n >= 2 && n <= 2 {
			if c := int64(32); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(4); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(32); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			return ""
		}
	case "HERRADURA HPKS-WOTS PUBLIC KEY":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1) * 32); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1) * 32); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			return ""
		}
	case "HERRADURA HPKS-WOTS SIGNATURE":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1) * 32); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1) * 32); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			return ""
		}
	case "HERRADURA HPKS-XMSS PRIVATE KEY":
		if n >= 4 && n <= 4 {
			if c := int64(32); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(1); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(4); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(32 * (1 << hkxMin(F(1), 32))); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(32); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(32 * (1 << hkxMin(F(1), 32))); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			return ""
		}
	case "HERRADURA HPKS-XMSS PUBLIC KEY":
		if n >= 2 && n <= 2 {
			if c := int64(32); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(1); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(32); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			return ""
		}
	case "HERRADURA HPKS-XMSS SIGNATURE":
		if n >= 5 && n <= 5 {
			if c := int64(4); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(1); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(2); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if c := int64(67 * (F(4)/8)); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(3) * 32); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 3 && lz[3] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 3)
			}
			if n > 4 && lz[4] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 4)
			}
			if c := int64(67 * (F(4)/8)); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64(F(3) * 32); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			return ""
		}
	case "HERRADURA HPKS-RING-V2 SIGNATURE":
		if n >= 5 && n <= 5 {
			if c := int64(2); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(32); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(F(2) * (96 + 2 * (F(1) * (F(0)/8) + (F(1) + 7)/8))); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(32); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			if n > 4 && lz[4] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 4)
			}
			return ""
		}
		if n >= 6 && n <= 6 {
			if c := int64(2); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(32); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(4); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if c := int64(F(2) * (96 + 2 * (F(1) * (F(0)/8) + (F(1) + 7)/8))); n > 5 && L(5) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 5, L(5), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(32); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			if n > 4 && lz[4] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 4)
			}
			if n > 5 && lz[5] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 5)
			}
			return ""
		}
	case "HERRADURA OPRF PRIVATE KEY":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			return ""
		}
	case "HERRADURA OPRF CLIENT STATE":
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(2)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(2)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA OPRF EVALUATION":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			return ""
		}
	case "HERRADURA PAKE RECORD":
		if n >= 3 && n <= 3 {
			if c := int64(32); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(4); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(4); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(32); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(4); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64(4); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			return ""
		}
	case "HERRADURA HPKST COMMITMENT":
		if n >= 4 && n <= 4 {
			if c := int64(2); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(F(3)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(3)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(3)/8); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if n > 3 && lz[3] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 3)
			}
			if c := int64(F(3)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(3)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64(F(3)/8); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			return ""
		}
	case "HERRADURA HPKST NONCE":
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(2)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(2)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(2)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(2)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
	case "HERRADURA HPKST AGGREGATE":
		if n >= 4 && n <= 4 {
			if c := int64(2); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(F(3)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(3)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(3)/8); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if n > 3 && lz[3] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 3)
			}
			if c := int64(F(3)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(3)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64(F(3)/8); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			return ""
		}
	case "HERRADURA HPKST PARTIAL":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			return ""
		}
	case "HERRADURA HPKST SIGNATURE":
		if n >= 4 && n <= 4 {
			if c := int64(2); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(F(3)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(3)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(3)/8); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if n > 3 && lz[3] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 3)
			}
			if c := int64(F(3)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(3)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64(F(3)/8); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			return ""
		}
	case "HERRADURA HCRED CREDENTIAL":
		if n >= 5 && n <= 5 {
			if c := int64(2); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1) * 3 * hkxMin(F(0)/8, 32)); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64((F(1) + 3)/4); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(F(1) * 2 * (F(0)/8)); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1) * 3 * hkxMin(F(0)/8, 32)); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			if c := int64((F(1) + 3)/4); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			if c := int64(F(1) * 2 * (F(0)/8)); n > 4 && !(int64(ew[4]) == c || (lz[4] == 2 && int64(ew[4])+1 == c) || (c == 0 && ew[4] == 1 && L(4) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 4, ew[4], c)
			}
			return ""
		}
		if n >= 6 && n <= 6 {
			if c := int64(2); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(4); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(1) * 3 * hkxMin(F(0)/8, 32)); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64((F(1) + 3)/4); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if c := int64(F(1) * 2 * (F(0)/8)); n > 5 && L(5) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 5, L(5), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(1) * 3 * hkxMin(F(0)/8, 32)); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			if c := int64((F(1) + 3)/4); n > 4 && !(int64(ew[4]) == c || (lz[4] == 2 && int64(ew[4])+1 == c) || (c == 0 && ew[4] == 1 && L(4) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 4, ew[4], c)
			}
			if c := int64(F(1) * 2 * (F(0)/8)); n > 5 && !(int64(ew[5]) == c || (lz[5] == 2 && int64(ew[5])+1 == c) || (c == 0 && ew[5] == 1 && L(5) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 5, ew[5], c)
			}
			return ""
		}
	case "HERRADURA SESSION KEY":
		if n >= 2 && n <= 2 {
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			return ""
		}
	case "HERRADURA DIGEST":
		if n >= 1 && n <= 1 {
			if c := int64(32); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(32); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			return ""
		}
	case "HERRADURA HDRBG STATE":
		if n >= 2 && n <= 2 {
			if c := int64(32); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(32); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			return ""
		}
	case "HERRADURA ENCRYPTED PRIVATE KEY":
		if n >= 6 && n <= 6 {
			if c := int64(16); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(4); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(32); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(32); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if c := int64(4); n > 5 && L(5) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 5, L(5), c)
			}
			if c := int64(F(5)); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(16); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(32); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			if c := int64(32); n > 4 && !(int64(ew[4]) == c || (lz[4] == 2 && int64(ew[4])+1 == c) || (c == 0 && ew[4] == 1 && L(4) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 4, ew[4], c)
			}
			if n > 5 && lz[5] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 5)
			}
			if c := int64(F(5)); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			return ""
		}
	case "HERRADURA CIPHERTEXT":
		if n >= 3 && n <= 3 && (F(0) == 0) {
			if c := int64(1); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64((F(2) + 7)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64((F(2) + 7)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
		if n >= 3 && n <= 3 {
			if c := int64(2); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64((F(2) + 7)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64((F(2) + 7)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64((F(2) + 7)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64((F(2) + 7)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			return ""
		}
		if n >= 4 && n <= 4 && (F(3) == 12323) {
			if c := int64(32); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(32); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(2); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64((F(3) + 7)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(32); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64(32); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			if n > 3 && lz[3] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 3)
			}
			if c := int64((F(3) + 7)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if e := hkxRuleBits(label, 0, v[0], int64(F(3)), true); e != "" {
				return e
			}
			return ""
		}
		if n >= 4 && n <= 4 && (F(0) == 5) {
			if c := int64(1); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(1); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(2); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64((F(3) + 7)/8); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if n > 3 && lz[3] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 3)
			}
			if c := int64((F(3) + 7)/8); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			if e := hkxRuleEquals(label, 1, F(1), int64(F(3)/4 + 1)); e != "" {
				return e
			}
			return ""
		}
		if n >= 4 && n <= 4 {
			if c := int64(1); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(2); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64((F(3) + 7)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64((F(3) + 7)/8); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 3 && lz[3] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 3)
			}
			if c := int64((F(3) + 7)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64((F(3) + 7)/8); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			return ""
		}
		if n >= 5 && n <= 5 {
			if c := int64(1); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(32); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(2); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if c := int64((F(4) + 7)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64((F(4) + 7)/8); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if c := int64(32); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			if n > 4 && lz[4] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 4)
			}
			if c := int64((F(4) + 7)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64((F(4) + 7)/8); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			return ""
		}
		if n >= 6 && n <= 6 {
			if c := int64(1); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(6); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(32); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if c := int64(2); n > 5 && L(5) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 5, L(5), c)
			}
			if c := int64((F(5) + 7)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(2)); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(32); n > 4 && !(int64(ew[4]) == c || (lz[4] == 2 && int64(ew[4])+1 == c) || (c == 0 && ew[4] == 1 && L(4) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 4, ew[4], c)
			}
			if n > 5 && lz[5] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 5)
			}
			if c := int64((F(5) + 7)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64(F(2)); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			return ""
		}
	case "HERRADURA SIGNATURE":
		if n >= 4 && n <= 4 {
			if c := int64(2); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(F(3)/8); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(F(3)/8); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(3)/8); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if n > 3 && lz[3] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 3)
			}
			if c := int64(F(3)/8); n > 0 && !(int64(ew[0]) == c || (lz[0] == 2 && int64(ew[0])+1 == c) || (c == 0 && ew[0] == 1 && L(0) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 0, ew[0], c)
			}
			if c := int64(F(3)/8); n > 1 && !(int64(ew[1]) == c || (lz[1] == 2 && int64(ew[1])+1 == c) || (c == 0 && ew[1] == 1 && L(1) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 1, ew[1], c)
			}
			if c := int64(F(3)/8); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			return ""
		}
		if n >= 5 && n <= 5 {
			if c := int64(2); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(F(1) * 3 * hkxMin(F(0)/8, 32)); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64((F(1) + 3)/4); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64(F(1) * 2 * (F(0)/8)); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if c := int64(F(1) * 3 * hkxMin(F(0)/8, 32)); n > 2 && !(int64(ew[2]) == c || (lz[2] == 2 && int64(ew[2])+1 == c) || (c == 0 && ew[2] == 1 && L(2) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 2, ew[2], c)
			}
			if c := int64((F(1) + 3)/4); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			if c := int64(F(1) * 2 * (F(0)/8)); n > 4 && !(int64(ew[4]) == c || (lz[4] == 2 && int64(ew[4])+1 == c) || (c == 0 && ew[4] == 1 && L(4) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 4, ew[4], c)
			}
			return ""
		}
		if n >= 6 && n <= 6 {
			if c := int64(2); n > 0 && L(0) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 0, L(0), c)
			}
			if c := int64(2); n > 1 && L(1) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 1, L(1), c)
			}
			if c := int64(4); n > 2 && L(2) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 2, L(2), c)
			}
			if c := int64(F(1) * 3 * hkxMin(F(0)/8, 32)); n > 3 && L(3) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 3, L(3), c)
			}
			if c := int64((F(1) + 3)/4); n > 4 && L(4) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 4, L(4), c)
			}
			if c := int64(F(1) * 2 * (F(0)/8)); n > 5 && L(5) > c {
				return fmt.Sprintf("%s: field %d is %d bytes (expected at most %d)", label, 5, L(5), c)
			}
			if n > 0 && lz[0] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 0)
			}
			if n > 1 && lz[1] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 1)
			}
			if n > 2 && lz[2] == 1 {
				return fmt.Sprintf("%s: field %d is encoded with a leading zero byte (expected minimal)", label, 2)
			}
			if c := int64(F(1) * 3 * hkxMin(F(0)/8, 32)); n > 3 && !(int64(ew[3]) == c || (lz[3] == 2 && int64(ew[3])+1 == c) || (c == 0 && ew[3] == 1 && L(3) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 3, ew[3], c)
			}
			if c := int64((F(1) + 3)/4); n > 4 && !(int64(ew[4]) == c || (lz[4] == 2 && int64(ew[4])+1 == c) || (c == 0 && ew[4] == 1 && L(4) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 4, ew[4], c)
			}
			if c := int64(F(1) * 2 * (F(0)/8)); n > 5 && !(int64(ew[5]) == c || (lz[5] == 2 && int64(ew[5])+1 == c) || (c == 0 && ew[5] == 1 && L(5) == 0)) {
				return fmt.Sprintf("%s: field %d is encoded in %d bytes (expected exactly %d)", label, 5, ew[5], c)
			}
			return ""
		}
	}
	return ""
}

// TODO #373: the value rules.  Each returns the refusal, or "".  A rule reads
// a fixed-width field, which the encoding check has already held to its exact
// width; hkxPad reads it at that width (DerParseSeq drops one leading 0x00).
func hkxPad(b []byte, w int64) []byte {
	out := make([]byte, w)
	if int64(len(b)) > w {
		b = b[int64(len(b))-w:]
	}
	copy(out[w-int64(len(b)):], b)
	return out
}

func hkxRuleCoef(label string, k int, x []byte, w int, cnt, bound int64, cbd bool) string {
	b := hkxPad(x, int64(w)*cnt)
	for j := int64(0); j < cnt; j++ {
		var c int64
		for i := 0; i < w; i++ {
			c = c<<8 | int64(b[j*int64(w)+int64(i)])
		}
		if cbd && !(c == 0 || c == 1 || c == bound-1) {
			return fmt.Sprintf("%s: field %d coefficient %d is %d (expected 0, 1 or %d)", label, k, j, c, bound-1)
		}
		if !cbd && c >= bound {
			return fmt.Sprintf("%s: field %d coefficient %d is %d (expected below %d)", label, k, j, c, bound)
		}
	}
	return ""
}

// le: an R-bit little-endian byte string (spare bits in the LAST byte);
// otherwise a plain integer below 2^R (spare bits in the FIRST).
func hkxRuleBits(label string, k int, x []byte, r int64, le bool) string {
	w := (r + 7) / 8
	i := int64(0)
	if le {
		i = w - 1
	}
	if w > 0 && r%8 != 0 && hkxPad(x, w)[i]>>(r%8) != 0 {
		return fmt.Sprintf("%s: field %d has bits at or above r = %d", label, k, r)
	}
	return ""
}

func hkxRuleSupport(label string, k int, x []byte, d, r int64) string {
	b := hkxPad(x, 2*d)
	seen := make(map[int64]bool, d)
	for j := int64(0); j < d; j++ {
		idx := int64(b[2*j])<<8 | int64(b[2*j+1])
		if idx >= r {
			return fmt.Sprintf("%s: field %d index %d is %d (expected below r = %d)", label, k, j, idx, r)
		}
		if seen[idx] {
			return fmt.Sprintf("%s: field %d repeats index %d", label, k, idx)
		}
		seen[idx] = true
	}
	return ""
}

func hkxRuleLePolyOf(label string, k int, x []byte, s int, sup []byte, d, r int64) string {
	w := (r + 7) / 8
	want := make([]byte, w)
	b := hkxPad(sup, 2*d)
	for j := int64(0); j < d; j++ {
		idx := int64(b[2*j])<<8 | int64(b[2*j+1])
		if idx < r {
			want[idx>>3] |= 1 << uint(idx&7)
		}
	}
	got := hkxPad(x, w)
	for i := range want {
		if got[i] != want[i] {
			return fmt.Sprintf("%s: field %d is not the polynomial of field %d", label, k, s)
		}
	}
	return ""
}

func hkxRuleEquals(label string, k int, x, want int64) string {
	if x == want {
		return ""
	}
	return fmt.Sprintf("%s: field %d is %d (expected %d)", label, k, x, want)
}
// TODO #379: genpkey's key parameter sets (--bits / --level); bits -1: no
// --bits value names the row.  ports: the CLIs that run the row today.
var paramSets = []paramSet{
	{"hkex-gf", 32, "", false, "demo", "at most 2^8 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hkex-gf", 64, "", false, "demo", "at most 2^11 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hkex-gf", 128, "", false, "demo", "at most 2^23 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hkex-gf", 256, "demo", true, "demo", "at most 2^36 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpks", 32, "", false, "demo", "at most 2^8 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpks", 64, "", false, "demo", "at most 2^11 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpks", 128, "", false, "demo", "at most 2^23 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpks", 256, "demo", true, "demo", "at most 2^36 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpks-nl", 32, "", false, "demo", "at most 2^8 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpks-nl", 64, "", false, "demo", "at most 2^11 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpks-nl", 128, "", false, "demo", "at most 2^23 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpks-nl", 256, "demo", true, "demo", "at most 2^36 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpke", 32, "", false, "demo", "at most 2^8 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpke", 64, "", false, "demo", "at most 2^11 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpke", 128, "", false, "demo", "at most 2^23 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpke", 256, "demo", true, "demo", "at most 2^36 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpke-nl", 32, "", false, "demo", "at most 2^8 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpke-nl", 64, "", false, "demo", "at most 2^11 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpke-nl", 128, "", false, "demo", "at most 2^23 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpke-nl", 256, "demo", true, "demo", "at most 2^36 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpke-nl3", 32, "", false, "demo", "at most 2^8 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpke-nl3", 64, "", false, "demo", "at most 2^11 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpke-nl3", 128, "", false, "demo", "at most 2^23 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hpke-nl3", 256, "demo", true, "demo", "at most 2^36 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"oprf", 32, "", false, "demo", "at most 2^8 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"oprf", 64, "", false, "demo", "at most 2^11 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"oprf", 128, "", false, "demo", "at most 2^23 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"oprf", 256, "demo", true, "demo", "at most 2^36 (Pohlig-Hellman; index calculus is cheaper)", "py go c java", ""},
	{"hkex-rnl", 32, "", false, "demo", "far below 2^87 (not estimated)", "py go c java", ""},
	{"hkex-rnl", 64, "", false, "demo", "far below 2^87 (not estimated)", "py go c java", ""},
	{"hkex-rnl", 128, "", false, "demo", "far below 2^87 (not estimated)", "py go c java", ""},
	{"hkex-rnl", 256, "demo", false, "demo", "far below 2^87 (not estimated)", "py go c java", ""},
	{"hkex-rnl", 512, "", false, "withdrawn", "~2^87 classical, ~2^79 quantum", "", "SECURITY.md withdraws ring dimension 512 (HKEX-RNL-128): about 87 classical bits, short of the 128 it was claimed to give"},
	{"hkex-rnl", 1024, "128", true, "production", ">= 2^128 classical (conjectured; SECURITY.md)", "py go c java", ""},
	{"hpks-stern", 32, "", false, "demo", "below 2^24", "py go c java", ""},
	{"hpks-stern", 64, "", false, "demo", "below 2^24", "py go c java", ""},
	{"hpks-stern", 128, "", false, "demo", "below 2^24", "py go c java", ""},
	{"hpks-stern", 256, "demo", true, "demo", "~2^24 by BJMM, ~2^38 by Prange (SECURITY.md)", "py go c java", ""},
	{"hpke-stern", 32, "", false, "demo", "below 2^24", "py go c java", ""},
	{"hpke-stern", 64, "", false, "demo", "below 2^24", "py go c java", ""},
	{"hpke-stern", 128, "", false, "demo", "below 2^24", "py go c java", ""},
	{"hpke-stern", 256, "demo", true, "demo", "~2^24 by BJMM, ~2^38 by Prange (SECURITY.md)", "py go c java", ""},
	{"hcred", 32, "", false, "demo", "research construction; its Stern-F half below 2^24", "py go c java", ""},
	{"hcred", 64, "", false, "demo", "research construction; its Stern-F half below 2^24", "py go c java", ""},
	{"hcred", 128, "", false, "demo", "research construction; its Stern-F half below 2^24", "py go c java", ""},
	{"hcred", 256, "demo", true, "demo", "research construction; its Stern-F half ~2^24 by BJMM, ~2^38 by Prange (SECURITY.md)", "py go c java", ""},
	{"hpks-stern", 2304, "128", false, "demo-only", "~2^133 classical (depth-3 BJMM), ~2^106 quantum (Grover-over-Prange); SecurityProofs-5.md 11.8.3", "py go c java", ""},
	{"hpke-stern", 2304, "128", false, "demo-only", "~2^133 classical (depth-3 BJMM), ~2^106 quantum (Grover-over-Prange); SecurityProofs-5.md 11.8.3", "py go c java", ""},
	{"hpke-stern-kem", -1, "128", true, "demo-only", "2^128 classical by its parameters (BIKE-128)", "py go c java", ""},
	{"hpke-rnl-kem", -1, "128", true, "research", "~2^241 classical Core-SVP (conjectured; SecurityProofs-10.md 11.99)", "py go c java", ""},
	{"hpks-zkp-nl", 8, "demo", true, "demo", "demonstration keypair; no security claim", "py go c java", ""},
}

var paramLevels = []string{"demo", "128", "192", "256"}
var paramFixed = []string{"hpks-wots", "hpks-xmss"}
var paramOwnBits = []string{"hpks-zkp-nl"}
var paramLevelNotes = map[string]string{
	"hcred": "hcred's own key (a Ring-LWR and syndrome-decoding pair proved in ZKBoo) has no 128-bit set; the ISSUER's hpks-stern key does: genpkey --algo hpks-stern --level 128",
	"hkex-gf": "the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)",
	"hpke": "the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)",
	"hpke-nl": "the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)",
	"hpke-nl3": "the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)",
	"hpks": "the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)",
	"hpks-nl": "the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)",
	"oprf": "the GF(2^n)* family is demo-only at every width (binary-field discrete logs fall to index calculus)",
}

// TODO #414: each enc/dec --algo's integrity (tag | none | aead-flag) and the
// warning enc/dec print to stderr when there is no tag.
var encIntegrity = map[string][2]string{
	"hske": {"none",
		"--algo hske has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (flipping ciphertext bit j flips plaintext bits j and j +/- n/4 under every key); for integrity use hske-duplex, hske-duplex3, hske-nla1 --aead, hske-nla3 --aead or encfile (TODO #414)"},
	"hske-otp": {"none",
		"--algo hske-otp has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (flipping ciphertext bit j flips a fixed 85-bit pattern of plaintext bits under every key; and the key is ONE-TIME: two ciphertexts under one key give away the XOR of their plaintexts); for integrity use hske-duplex, hske-duplex3, hske-nla1 --aead, hske-nla3 --aead or encfile (TODO #414)"},
	"hske-nla1": {"aead-flag",
		"--algo hske-nla1 has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (without --aead, flipping ciphertext bit j flips plaintext bit j); for integrity use hske-duplex, hske-duplex3, hske-nla1 --aead, hske-nla3 --aead or encfile (TODO #414)"},
	"hske-nla2": {"none",
		"--algo hske-nla2 has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (a flipped bit scrambles about half the block, and nothing detects it); for integrity use hske-duplex, hske-duplex3, hske-nla1 --aead, hske-nla3 --aead or encfile (TODO #414)"},
	"hske-nla3": {"aead-flag",
		"--algo hske-nla3 has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (without --aead, a flipped bit scrambles about half the block, and nothing detects it); for integrity use hske-duplex, hske-duplex3, hske-nla1 --aead, hske-nla3 --aead or encfile (TODO #414)"},
	"hske-duplex": {"tag",
		""},
	"hske-duplex3": {"tag",
		""},
	"hpke": {"none",
		"--algo hpke has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (flipping bit j of E flips plaintext bits j and j +/- n/4 under every key); no asymmetric mode has a tag: sign the ciphertext, or agree a key with kex and use an authenticated symmetric mode (TODO #414)"},
	"hpke-nl": {"none",
		"--algo hpke-nl has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (a flipped bit scrambles about half the block, and nothing detects it); no asymmetric mode has a tag: sign the ciphertext, or agree a key with kex and use an authenticated symmetric mode (TODO #414)"},
	"hpke-nl3": {"none",
		"--algo hpke-nl3 has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (a flipped bit scrambles about half the block, and nothing detects it); no asymmetric mode has a tag: sign the ciphertext, or agree a key with kex and use an authenticated symmetric mode (TODO #414)"},
	"hpke-stern-kem": {"none",
		"--algo hpke-stern-kem has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (flipping bit j of E flips plaintext bits j and j +/- n/4 under every key; a corrupt syndrome decrypts to garbage by design, as implicit rejection requires (TODO #235)); no asymmetric mode has a tag: sign the ciphertext, or agree a key with kex and use an authenticated symmetric mode (TODO #414)"},
	"hpke-rnl-kem": {"none",
		"--algo hpke-rnl-kem has no integrity check: a modified ciphertext or the wrong key decrypts to wrong bytes with exit 0 (flipping bit j of E flips plaintext bits j and j +/- n/4 under every key; a corrupt u or v decrypts to garbage by design, as implicit rejection requires (TODO #455)); no asymmetric mode has a tag: sign the ciphertext, or agree a key with kex and use an authenticated symmetric mode (TODO #414)"},
}

// END GENERATED key-label table

// pemFileLabel returns the first PEM BEGIN label in path, or "" (unreadable or
// not PEM).
func pemFileLabel(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	text := string(raw)
	i := strings.Index(text, "-----BEGIN ")
	if i < 0 {
		return ""
	}
	j := strings.Index(text[i+11:], "-----")
	if j <= 0 {
		return ""
	}
	label := text[i+11 : i+11+j]
	// TODO #479: a label is printable ASCII, the PEM parser's own rule.  A byte
	// outside 0x20-0x7E is a peer's terminal escape, not a label: no label, so
	// nothing echoes it and the loader refuses the file as malformed.
	for k := 0; k < len(label); k++ {
		if label[k] < 0x20 || label[k] > 0x7E {
			return ""
		}
	}
	return label
}

// checkKeyLabels refuses a key whose PEM label this operation does not accept
// (TODO #366).  Only KEY labels are judged (ending in PRIVATE KEY or PUBLIC KEY,
// the passphrase envelope is refused by name, TODO #397): a response, session key or hex key goes
// on to the loader, whose own message is the more specific one.
func checkKeyLabels(cmd string, fs *flag.FlagSet) {
	algo := ""
	if f := fs.Lookup("algo"); f != nil {
		algo = f.Value.String()
	}
	for _, r := range keySites {
		if r.cmd != cmd || r.algo != algo {
			continue
		}
		f := fs.Lookup(strings.TrimPrefix(r.flag, "--"))
		if f == nil || f.Value.String() == "" {
			continue
		}
		paths := []string{f.Value.String()}
		// A key LIST: hpks-ring's --ring, and hpks-t's --pubkey (TODO #412).
		if r.flag == "--ring" || (r.flag == "--pubkey" && algo == "hpks-t") {
			paths = strings.Split(paths[0], ",")
		}
		for _, p := range paths {
			label := pemFileLabel(strings.TrimSpace(p))
			// TODO #397: an envelope is refused here, by name, in every key
			// slot; four slots' loaders read it as key material and exited 0.
			if label == lblEncPriv {
				where := cmd
				if algo != "" {
					where = cmd + " --algo " + algo
				}
				q := strings.TrimSpace(p)
				fmt.Fprintf(os.Stderr, "%s: %s is a passphrase-encrypted private key; decrypt it "+
					"first with `pkey --decrypt --passphrase ... --in %s --out plain.pem`\n", where, q, q)
				hkxExit(1)
			}
			if label == "" ||
				!(strings.HasSuffix(label, "PRIVATE KEY") || strings.HasSuffix(label, "PUBLIC KEY")) {
				continue
			}
			ok := false
			for _, l := range r.labels {
				if l == label {
					ok = true
				}
			}
			if !ok {
				where := cmd
				if algo != "" {
					where = cmd + " --algo " + algo
				}
				fmt.Fprintf(os.Stderr, "%s: wrong key type: %s holds '%s'; accepted: %s\n",
					where, r.flag, label, r.tags)
				hkxExit(1)
			}
		}
	}
}

// BEGIN GENERATED help synopsis (spec/generate_spec.py, TODO #339) -- DO NOT EDIT.
const helpSynopsis = `Subcommands and the flags each one reads (generated from this CLI's
own parser by spec/generate_spec.py; the notes below say which are
required):
  cred-issue           --in --our --out --rounds
  cred-prove           --in --msg --out --rounds
  cred-verify          --cred --issuer --min-rounds --msg --proof --pubkey
                       --rounds
  dec                  --ad --algo --in --key --out
                       --algo: hske hske-otp hske-nla1 hske-nla2 hske-nla3
                               hske-duplex hske-duplex3 hpke hpke-nl hpke-nl3
                               hpke-stern-kem hpke-rnl-kem
                       NO INTEGRITY (TODO #414): hske hske-otp hske-nla1
                               (unless --aead) hske-nla2 hske-nla3 (unless
                               --aead) hpke hpke-nl hpke-nl3 hpke-stern-kem
                               hpke-rnl-kem
  decfile              --algo --in --key --out
                       --algo: hske-nla1
  dgst                 --algo --in --out
                       --algo: hfscx-256 hfscx-256-ds
  enc                  --ad --aead --algo --in --key --out --pubkey
                       --algo: hske hske-otp hske-nla1 hske-nla2 hske-nla3
                               hske-duplex hske-duplex3 hpke hpke-nl hpke-nl3
                               hpke-stern-kem hpke-rnl-kem
                       NO INTEGRITY (TODO #414): hske hske-otp hske-nla1
                               (unless --aead) hske-nla2 hske-nla3 (unless
                               --aead) hpke hpke-nl hpke-nl3 hpke-stern-kem
                               hpke-rnl-kem
  encfile              --algo --in --key --out
                       --algo: hske-nla1
  genpkey              --algo --bits --kdf-iterations --level --out
                       --passphrase --passphrase-file --xmss-height
                       --algo: hcred hkex-gf hkex-rnl hpke hpke-nl hpke-nl3
                               hpke-rnl-kem hpke-stern hpke-stern-kem hpks
                               hpks-nl hpks-stern hpks-wots hpks-xmss
                               hpks-zkp-nl oprf
  kex                  --algo --kdf --our --our-kem --out --their --their-kem
                       --algo: hkex-gf hkex-rnl hybrid-rnl-stern
  oprf-blind           --bits --in --out
  oprf-eval            --in --key --out
  oprf-unblind         --eval --out --state
  pake-demo            --key --password --password-file
  pake-register        --key --out --password --password-file
  pkey                 --decrypt --encrypt --in --kdf-iterations --out
                       --passphrase --passphrase-file --pubout --text
  rand                 --bytes --hex --out --personalization --reseed --seed
                       --state
  shell                (no flags)
  sign                 --algo --digest --in --key --out --ring --rounds
                       --algo: hpks hpks-nl hpks-stern rnl-sigma nl-zkboo
                               nl-zkbpp hpks-xmss hpks-wots hpks-ring
  threshold-aggregate  --commit --commits --digest --in --out
  threshold-combine    --aggregate --out --partial --partials
  threshold-commit     --commit-out --key --nonce-out
  threshold-respond    --aggregate --commit --commits --digest --in --key
                       --nonce --out
  threshold-verify     --digest --in --pubkey --sig
  twk                  --bidx --context --decrypt --encrypt --in --key --out
                       --sector --v3
  verify               --algo --digest --in --min-rounds --pubkey --ring --sig
                       --algo: hpks hpks-nl hpks-stern rnl-sigma nl-zkboo
                               nl-zkbpp hpks-xmss hpks-wots hpks-ring hpks-t
`
// END GENERATED help synopsis


// ── HPKS-T threshold signing (TODO #106) ─────────────────────────────────────

// loadHpksPrivForThreshold loads hpks or hpks-nl private key; returns (priv, pub, n).
func loadHpksPrivForThreshold(path string) (*big.Int, *big.Int, int) {
	label, ints, err := readPEMInts(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "threshold: cannot read key %s: %v\n", path, err)
		hkxExit(1)
	}
	if label != lblHpksPriv && label != lblHpksNLPriv {
		fmt.Fprintf(os.Stderr, "threshold: expected hpks or hpks-nl key, got %q\n", label)
		hkxExit(1)
	}
	n    := gfWidth(wireInt(ints[2], "n", "threshold"), "threshold")
	// TODO #388: HPKS-T (MuSig2 coefficients, aggregation, verify) is defined at
	// 256 bits only; refuse a narrower key here, before it writes a commitment
	// that threshold-aggregate cannot read (same message as C and Python).
	if n != 256 {
		fmt.Fprintf(os.Stderr, "threshold: the key is %d-bit; threshold signing runs at 256 bits only\n", n)
		hkxExit(1)
	}
	priv := new(big.Int).SetBytes(fitBytes(ints[0], n/8, "private key", "threshold"))
	pub  := new(big.Int).SetBytes(fitBytes(ints[1], n/8, "public key", "threshold"))
	return priv, pub, n
}

// encodeHpkstCommit encodes (R_j1, R_j2, C_j, n) as HPKST COMMITMENT PEM
// (two nonces since v24.0.0, TODO #466).
func encodeHpkstCommit(Rj1, Rj2, Cj *big.Int, n int) (string, error) {
	nb := n / 8
	a, e1 := derIntBig(Rj1, nb)
	a2, e4 := derIntBig(Rj2, nb)
	b, e2 := derIntBig(Cj, nb)
	c, e3 := derIntSmall(n)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		return "", fmt.Errorf("encodeHpkstCommit: DER error")
	}
	seq, err := DerSeqEnc(a, a2, b, c)
	if err != nil {
		return "", err
	}
	return PemWrap(lblHpkstCommit, seq), nil
}

// encodeHpkstNonce encodes (k_j1, k_j2, n) as HPKST NONCE PEM (TODO #466).
func encodeHpkstNonce(kj1, kj2 *big.Int, n int) (string, error) {
	nb := n / 8
	a, e1 := derIntBig(kj1, nb)
	a2, e3 := derIntBig(kj2, nb)
	b, e2 := derIntSmall(n)
	if e1 != nil || e2 != nil || e3 != nil {
		return "", fmt.Errorf("encodeHpkstNonce: DER error")
	}
	seq, err := DerSeqEnc(a, a2, b)
	if err != nil {
		return "", err
	}
	return PemWrap(lblHpkstNonce, seq), nil
}

// encodeHpkstAggregate encodes (R, C_agg, e, n) as HPKST AGGREGATE PEM.
func encodeHpkstAggregate(R, Cagg, e *big.Int, n int) (string, error) {
	nb := n / 8
	a, e1 := derIntBig(R, nb)
	b, e2 := derIntBig(Cagg, nb)
	c, e3 := derIntBig(e, nb)
	d, e4 := derIntSmall(n)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		return "", fmt.Errorf("encodeHpkstAggregate: DER error")
	}
	seq, err := DerSeqEnc(a, b, c, d)
	if err != nil {
		return "", err
	}
	return PemWrap(lblHpkstAggregate, seq), nil
}

// encodeHpkstPartial encodes (s_j, n) as HPKST PARTIAL PEM.
func encodeHpkstPartial(sj *big.Int, n int) (string, error) {
	nb := n / 8
	a, e1 := derIntBig(sj, nb)
	b, e2 := derIntSmall(n)
	if e1 != nil || e2 != nil {
		return "", fmt.Errorf("encodeHpkstPartial: DER error")
	}
	seq, err := DerSeqEnc(a, b)
	if err != nil {
		return "", err
	}
	return PemWrap(lblHpkstPartial, seq), nil
}

// encodeHpkstSig encodes (C_agg, R, s, n) as HPKST SIGNATURE PEM.
func encodeHpkstSig(Cagg, R, s *big.Int, n int) (string, error) {
	nb := n / 8
	a, e1 := derIntBig(Cagg, nb)
	b, e2 := derIntBig(R, nb)
	c, e3 := derIntBig(s, nb)
	d, e4 := derIntSmall(n)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil {
		return "", fmt.Errorf("encodeHpkstSig: DER error")
	}
	seq, err := DerSeqEnc(a, b, c, d)
	if err != nil {
		return "", err
	}
	return PemWrap(lblHpkstSig, seq), nil
}

// stringFlags collects all occurrences of a flag name from args (e.g. "--commit"),
// taking EVERY following non-"--" token as a value, not just the first.
//
// TODO #270: Go and C accepted only "--commit a --commit b" while Python and Java
// accepted only "--commits a b", so one capability had two spellings and a documented
// threshold command line did not port between CLIs.  All four now take both names with
// both syntaxes; multiValueFlags is the entry point that unions the two names.
func stringFlags(args []string, name string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		if args[i] != name {
			continue
		}
		for j := i + 1; j < len(args) && !strings.HasPrefix(args[j], "--"); j++ {
			out = append(out, args[j])
		}
	}
	return out
}

// multiValueFlags unions the plural and singular spellings of a repeated path flag.
// Mixing the two NAMES is refused rather than concatenated: the list order is
// consensus-critical -- threshold-respond must see the order threshold-aggregate did --
// so there is no defensible interleaving, and silently choosing one would produce a
// wrong signature rather than an error.
func multiValueFlags(args []string, cmd, plural, singular string) []string {
	// TODO #381: a list flag given with no value is refused as such, not
	// reported later as the list being absent.
	for i, a := range args {
		if (a == plural || a == singular) && (i+1 == len(args) || strings.HasPrefix(args[i+1], "--")) {
			fmt.Fprintf(os.Stderr, "%s: %s needs a value\n", cmd, a)
			hkxExit(2)
		}
	}
	p := stringFlags(args, plural)
	sg := stringFlags(args, singular)
	if len(p) > 0 && len(sg) > 0 {
		fmt.Fprintf(os.Stderr, "%s: use %s or %s, not both (they name the same list, "+
			"and mixing them leaves its order undefined)\n", cmd, plural, singular)
		hkxExit(1)
	}
	if len(p) > 0 {
		return p
	}
	return sg
}

func cmdThresholdCommit(args []string) {
	fs      := flag.NewFlagSet("threshold-commit", flag.ContinueOnError)
	key     := fs.String("key", "", "hpks or hpks-nl private key PEM")
	commitOut := fs.String("commit-out", "", "Output commitment PEM")
	nonceOut  := fs.String("nonce-out",  "", "Output nonce PEM")
	parseArgs(fs, args)
	checkKeyLabels("threshold-commit", fs) // TODO #366
	if *key == "" || *commitOut == "" || *nonceOut == "" {
		fmt.Fprintln(os.Stderr, "threshold-commit: --key, --commit-out, --nonce-out required")
		hkxExit(1)
	}
	_, pub, n := loadHpksPrivForThreshold(*key)
	// TODO #466: two nonces per signer (MuSig2), drawn k_j1 then k_j2
	kj1       := NewRandBitArray(n)
	kj2       := NewRandBitArray(n)
	n = gfWidth(n, "threshold-commit")
	Rj1       := GfPow(GfGenBA(n), kj1).BigInt()
	Rj2       := GfPow(GfGenBA(n), kj2).BigInt()

	commitPEM, err := encodeHpkstCommit(Rj1, Rj2, pub, n)
	if err != nil { die("threshold-commit", err) }
	noncePEM, err  := encodeHpkstNonce(kj1.BigInt(), kj2.BigInt(), n)
	if err != nil { die("threshold-commit", err) }
	if err := writeString(*commitOut, commitPEM); err != nil { die("threshold-commit", err) }
	if err := writeString(*nonceOut, noncePEM); err != nil { die("threshold-commit", err) }
}

// hpkstMsgBlock is the HPKS-T message block: the input, pre-hashed unless
// digest is "none", else its first n/8 bytes zero-padded.  ONE helper for
// aggregate and respond, so a signer recomputes e over exactly what the
// coordinator hashed (TODO #462).
func hpkstMsgBlock(cmd, in, digest string, n int) *BitArray {
	inBytes, err := readFile(in)
	if err != nil { die(cmd, err) }
	if digest == "hfscx-256" { inBytes = Hfscx256(inBytes, nil) }
	return NewBitArray(n, new(big.Int).SetBytes(msgPad(inBytes, n/8)))
}

// hpkstLoadCommits reads the --commits list: each signer's two nonce
// commitments R_j1, R_j2 and public key C_j (TODO #466).
func hpkstLoadCommits(cmd string, paths []string, n int) (R1s, R2s, pubs []*big.Int) {
	R1s = make([]*big.Int, len(paths))
	R2s = make([]*big.Int, len(paths))
	pubs = make([]*big.Int, len(paths))
	for i, cp := range paths {
		label, ints, cerr := readPEMInts(cp)
		if cerr != nil { die(cmd, cerr) }
		if label != lblHpkstCommit || len(ints) < 3 {
			fmt.Fprintf(os.Stderr, "%s: invalid commitment PEM: %s\n", cmd, cp)
			hkxExit(1)
		}
		if len(ints) > 3 {   // TODO #371: a commitment at another width was read at ours
			bounded(wireInt(ints[3], "commitment n", cmd), n, n, "commitment n", cmd)
		}
		R1s[i] = new(big.Int).SetBytes(fitBytes(ints[0], n/8, "commitment R", cmd))
		R2s[i] = new(big.Int).SetBytes(fitBytes(ints[1], n/8, "commitment R", cmd))
		pubs[i] = new(big.Int).SetBytes(fitBytes(ints[2], n/8, "public key", cmd))
	}
	return
}

// hpkstSessionNonce is the HPKS-T session nonce (MuSig2, TODO #466):
// R1 = prod R_j1, R2 = prod R_j2, b = HpkstNonceCoeff(C_agg, R1, R2, msg),
// R = R1 * R2^b.  ONE helper for aggregate and respond, so a signer recomputes
// R exactly as the coordinator did.  Returns (b, R).
func hpkstSessionNonce(R1s, R2s []*big.Int, cAgg *big.Int, msg *BitArray, n int) (*big.Int, *big.Int) {
	R1, R2 := big.NewInt(1), big.NewInt(1)
	for i := range R1s {
		R1 = GfMul(NewBitArray(n, R1), NewBitArray(n, R1s[i])).BigInt()
		R2 = GfMul(NewBitArray(n, R2), NewBitArray(n, R2s[i])).BigInt()
	}
	b := HpkstNonceCoeff(NewBitArray(n, cAgg), NewBitArray(n, R1), NewBitArray(n, R2), msg).BigInt()
	R := GfMul(NewBitArray(n, R1), GfPow(NewBitArray(n, R2), NewBitArray(n, b))).BigInt()
	return b, R
}

func cmdThresholdAggregate(args []string) {
	commitPaths := multiValueFlags(args, "threshold-aggregate", "--commits", "--commit")

	fs     := flag.NewFlagSet("threshold-aggregate", flag.ContinueOnError)
	in     := fs.String("in", "-", "Message input file")
	out    := fs.String("out", "-", "Output aggregate PEM")
	digest := fs.String("digest", "", "Pre-hash: hfscx-256 (default) or none (pad/truncate to 32 bytes)")
	parseArgs(fs, filterMultiFlags(args, "--commits", "--commit"))
	digestValue("threshold-aggregate", digest)
	if len(commitPaths) == 0 {
		fmt.Fprintln(os.Stderr, "threshold-aggregate: --commits (or --commit) is required")
		hkxExit(1)
	}

	n     := 256
	msgBa := hpkstMsgBlock("threshold-aggregate", *in, *digest, n)
	R1s, R2s, pubs := hpkstLoadCommits("threshold-aggregate", commitPaths, n)
	Cagg, _ := HpkstAggregatePublickeys(pubs)
	_, R  := hpkstSessionNonce(R1s, R2s, Cagg, msgBa, n)

	RBa   := NewBitArray(n, R)
	eBa   := HpksNlChallenge(RBa, msgBa)
	eBig  := new(big.Int).SetBytes(eBa.Bytes())

	pemOut, err := encodeHpkstAggregate(R, Cagg, eBig, n)
	if err != nil { die("threshold-aggregate", err) }
	if err := writeString(*out, pemOut); err != nil { die("threshold-aggregate", err) }
}

// filterMultiFlags removes every "--flag v1 v2 ..." run from args so the remainder can
// be parsed by flag.FlagSet without unknown-flag errors.  Variadic since TODO #270:
// BOTH spellings must be stripped, or flag.Parse chokes on the one it was not told
// about -- and it must skip all of a run's values, not just the first, now that
// stringFlags consumes them.
func filterMultiFlags(args []string, names ...string) []string {
	isName := func(a string) bool {
		for _, n := range names {
			if a == n {
				return true
			}
		}
		return false
	}
	var out []string
	for i := 0; i < len(args); i++ {
		if isName(args[i]) {
			for i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
				i++
			}
			continue
		}
		out = append(out, args[i])
	}
	return out
}

// TODO #461: a threshold nonce is used ONCE.  Two partials s = k - x*mu*e
// under one k and two challenges give x = (s1 - s2) / (mu * (e2 - e1)), the
// signer's private key.  threshold-respond overwrites the nonce file with this
// marker before it computes s_j, so a second respond on the same file refuses.
// The bytes are the same in all four CLIs.
const hpkstNonceConsumed = "HERRADURA HPKST NONCE CONSUMED\n"

// hpkstNonceRead is the ONE reader of a threshold nonce file (TODO #461).  It
// fails CLOSED: the file must be a regular file (not stdin, a link, a pipe or a
// device), since it is overwritten when used, and must not hold the consumed
// marker.  The bytes it parses are the ones it judged.
func hpkstNonceRead(path string) (string, [][]byte, error) {
	if path == "" || path == "-" {
		fmt.Fprintln(os.Stderr, "threshold-respond: --nonce must be a regular file (it is "+
			"consumed when used); it cannot be stdin, a pipe or a device")
		hkxExit(1)
	}
	b, why := openReadRegular(path, 1<<20)
	if why != "" {
		fmt.Fprintf(os.Stderr, "threshold-respond: nonce file %s is %s\n", path, why)
		hkxExit(1)
	}
	if string(b) == hpkstNonceConsumed {
		fmt.Fprintf(os.Stderr, "threshold-respond: nonce file %s was already consumed by "+
			"threshold-respond; run threshold-commit again (two responses under one nonce "+
			"reveal the private key)\n", path)
		hkxExit(1)
	}
	return parsePEMInts(path, b)
}

// hpkstNonceBurn overwrites a threshold nonce file with the consumed marker,
// durably, or exits (TODO #461).  It runs BEFORE the partial signature exists;
// a failure after the burn only wastes the nonce, which is the safe side.
func hpkstNonceBurn(path string) {
	if err := writeOutFile(path, []byte(hpkstNonceConsumed), true); err != nil {
		fmt.Fprintf(os.Stderr, "threshold-respond: cannot consume nonce file %s; no partial "+
			"signature written\n", path)
		hkxExit(1)
	}
}

func cmdThresholdRespond(args []string) {
	commitPaths := multiValueFlags(args, "threshold-respond", "--commits", "--commit")
	rest        := filterMultiFlags(args, "--commits", "--commit")

	fs        := flag.NewFlagSet("threshold-respond", flag.ContinueOnError)
	key       := fs.String("key", "", "hpks or hpks-nl private key PEM")
	aggregate := fs.String("aggregate", "", "Aggregate PEM from coordinator")
	nonce     := fs.String("nonce", "", "Nonce PEM from threshold-commit; consumed when used (TODO #461)")
	out       := fs.String("out", "-", "Output partial signature PEM")
	in        := fs.String("in", "", "The message being signed; respond refuses an aggregate whose e is not H(R, message) (TODO #462)")
	digest    := fs.String("digest", "", "Pre-hash: hfscx-256 (default) or none; must match threshold-aggregate")
	parseArgs(fs, rest)
	checkKeyLabels("threshold-respond", fs) // TODO #366
	digestValue("threshold-respond", digest)
	if *key == "" || *aggregate == "" || *nonce == "" {
		fmt.Fprintln(os.Stderr, "threshold-respond: --key, --aggregate, --nonce required")
		hkxExit(1)
	}
	if *in == "" {
		fmt.Fprintln(os.Stderr, "threshold-respond: --in required (the message being signed; TODO #462)")
		hkxExit(1)
	}
	if len(commitPaths) == 0 {
		fmt.Fprintln(os.Stderr, "threshold-respond: --commits (or --commit) is required")
		hkxExit(1)
	}

	priv, ourPub, n := loadHpksPrivForThreshold(*key)

	// Load aggregate PEM
	aggLabel, aggInts, err := readPEMInts(*aggregate)
	if err != nil { die("threshold-respond", err) }
	if aggLabel != lblHpkstAggregate || len(aggInts) < 3 {
		fmt.Fprintln(os.Stderr, "threshold-respond: invalid aggregate PEM")
		hkxExit(1)
	}
	Ragg := new(big.Int).SetBytes(aggInts[0])
	Cagg := new(big.Int).SetBytes(aggInts[1])
	eBig := new(big.Int).SetBytes(aggInts[2])

	// Load nonce PEM through its one strict reader (TODO #461)
	nonceLabel, nonceInts, err := hpkstNonceRead(*nonce)
	if err != nil { die("threshold-respond", err) }
	if nonceLabel != lblHpkstNonce || len(nonceInts) < 2 {
		fmt.Fprintln(os.Stderr, "threshold-respond: invalid nonce PEM")
		hkxExit(1)
	}
	kj1 := new(big.Int).SetBytes(nonceInts[0])
	kj2 := new(big.Int).SetBytes(nonceInts[1])

	// Load R_j1, R_j2 and pubkeys from commitments
	R1s, R2s, pubs := hpkstLoadCommits("threshold-respond", commitPaths, n)

	// Compute mu_j
	CaggCalc, coeffs := HpkstAggregatePublickeys(pubs)
	ourIdx := -1
	for i, p := range pubs {
		if p.Cmp(ourPub) == 0 { ourIdx = i; break }
	}
	if ourIdx < 0 {
		fmt.Fprintln(os.Stderr, "threshold-respond: our public key not found in commits")
		hkxExit(1)
	}
	mu := coeffs[ourIdx]

	// TODO #462: recompute what this signer is asked to sign and refuse a
	// mismatch, in this order (each check assumes the ones before it): C_agg
	// from the --commits members, our commitment's R_j1 = g^k_j1 and
	// R_j2 = g^k_j2, R = R1 * R2^b (MuSig2, TODO #466; b binds C_agg and the
	// message), e = H(R, msg) for --in.  Before #462 the coordinator's e was
	// signed as given, so a co-signer could not tell which message, R or group
	// it authorised.
	refuse := func(msg string) { fmt.Fprintln(os.Stderr, "threshold-respond: "+msg); hkxExit(1) }
	if CaggCalc.Cmp(Cagg) != 0 {
		refuse("the aggregate's C_agg is not the key the --commits members aggregate to")
	}
	if GfPow(GfGenBA(n), NewBitArray(n, kj1)).BigInt().Cmp(R1s[ourIdx]) != 0 ||
		GfPow(GfGenBA(n), NewBitArray(n, kj2)).BigInt().Cmp(R2s[ourIdx]) != 0 {
		refuse("our commitment in --commits does not carry this nonce's R_j1 = g^k_j1 and R_j2 = g^k_j2")
	}
	msgBa := hpkstMsgBlock("threshold-respond", *in, *digest, n)
	bBig, Rcalc := hpkstSessionNonce(R1s, R2s, CaggCalc, msgBa, n)
	if Rcalc.Cmp(Ragg) != 0 {
		refuse("the aggregate's R is not R1 * R2^b for the --commits nonces and the message (--in, --digest)")
	}
	eCalc := new(big.Int).SetBytes(HpksNlChallenge(NewBitArray(n, Rcalc), msgBa).Bytes())
	if eCalc.Cmp(eBig) != 0 {
		refuse("the aggregate's challenge e is not H(R, message) for --in; " +
			"it signs a different message (or --digest differs)")
	}

	// TODO #461: every input has been read and checked; consume the nonce
	// before s_j exists, so this file can never answer a second challenge.
	hpkstNonceBurn(*nonce)

	// s_j = (k_j1 + b * k_j2 - priv * mu_j * e) mod ord (MuSig2, TODO #466)
	ord := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(n)), big.NewInt(1))
	ame := new(big.Int).Mul(priv, mu)
	ame.Mul(ame, eBig)
	ame.Mod(ame, ord)
	sj := new(big.Int).Mul(bBig, kj2)
	sj.Add(sj, kj1)
	sj.Sub(sj, ame)
	sj.Mod(sj, ord)
	if sj.Sign() < 0 { sj.Add(sj, ord) }

	pemOut, err := encodeHpkstPartial(sj, n)
	if err != nil { die("threshold-respond", err) }
	if err := writeString(*out, pemOut); err != nil { die("threshold-respond", err) }
}

func cmdThresholdCombine(args []string) {
	partialPaths := multiValueFlags(args, "threshold-combine", "--partials", "--partial")
	rest         := filterMultiFlags(args, "--partials", "--partial")

	fs        := flag.NewFlagSet("threshold-combine", flag.ContinueOnError)
	aggregate := fs.String("aggregate", "", "Aggregate PEM")
	out       := fs.String("out", "-", "Output HPKST SIGNATURE PEM")
	parseArgs(fs, rest)
	if *aggregate == "" {
		fmt.Fprintln(os.Stderr, "threshold-combine: --aggregate required")
		hkxExit(1)
	}
	if len(partialPaths) == 0 {
		fmt.Fprintln(os.Stderr, "threshold-combine: --partials (or --partial) is required")
		hkxExit(1)
	}

	aggLabel, aggInts, err := readPEMInts(*aggregate)
	if err != nil { die("threshold-combine", err) }
	if aggLabel != lblHpkstAggregate || len(aggInts) < 2 {
		fmt.Fprintln(os.Stderr, "threshold-combine: invalid aggregate PEM")
		hkxExit(1)
	}
	R    := new(big.Int).SetBytes(aggInts[0])
	Cagg := new(big.Int).SetBytes(aggInts[1])
	n    := 256
	ord  := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(n)), big.NewInt(1))

	sAcc := big.NewInt(0)
	for _, pp := range partialPaths {
		label, ints, perr := readPEMInts(pp)
		if perr != nil { die("threshold-combine", perr) }
		if label != lblHpkstPartial || len(ints) < 1 {
			fmt.Fprintf(os.Stderr, "threshold-combine: invalid partial PEM: %s\n", pp)
			hkxExit(1)
		}
		sj := new(big.Int).SetBytes(ints[0])
		sAcc.Add(sAcc, sj)
		sAcc.Mod(sAcc, ord)
	}

	pemOut, err := encodeHpkstSig(Cagg, R, sAcc, n)
	if err != nil { die("threshold-combine", err) }
	if err := writeString(*out, pemOut); err != nil { die("threshold-combine", err) }
}

func cmdThresholdVerify(args []string) {
	fs     := flag.NewFlagSet("threshold-verify", flag.ContinueOnError)
	in     := fs.String("in", "-", "Message input file")
	sig    := fs.String("sig", "", "HPKST SIGNATURE PEM file")
	digest := fs.String("digest", "", "Pre-hash: hfscx-256 (default) or none (pad/truncate to 32 bytes)")
	pubkey := fs.String("pubkey", "", "the signing group's public keys, comma-separated (TODO #412)")
	parseArgs(fs, args)
	digestValue("threshold-verify", digest)
	if *sig == "" {
		fmt.Fprintln(os.Stderr, "threshold-verify: --sig required")
		hkxExit(1)
	}

	inBytes, err := readFile(*in)
	if err != nil { die("threshold-verify", err) }
	if *digest == "hfscx-256" { inBytes = Hfscx256(inBytes, nil) }

	sigLabel, sigInts, err := readPEMInts(*sig)
	if err != nil { die("threshold-verify", err) }
	if sigLabel != lblHpkstSig || len(sigInts) < 3 {
		fmt.Fprintln(os.Stderr, "threshold-verify: invalid HPKST SIGNATURE PEM")
		hkxExit(1)
	}
	Cagg := new(big.Int).SetBytes(sigInts[0])
	R    := new(big.Int).SetBytes(sigInts[1])
	s    := new(big.Int).SetBytes(sigInts[2])
	n    := 256

	// TODO #412: the signature carries its aggregate key, and checking it
	// against that key alone proves only that SOME group signed.  The group to
	// trust is --pubkey's: every member's public key, comma-separated (L is
	// built sorted, so their order does not matter).  The signature must carry
	// exactly the aggregate those keys give.
	if *pubkey == "" {
		fmt.Fprintln(os.Stderr, "verify: hpks-t needs --pubkey: the signing group's public keys, comma-separated")
		hkxExit(1)
	}
	var members []*big.Int
	for _, p := range strings.Split(*pubkey, ",") {
		p = strings.TrimSpace(p)
		lbl, ints, perr := readPEMInts(p)
		if perr != nil {
			die("verify", perr)
		}
		if lbl != lblHpksPub && lbl != lblHpksNLPub {
			fmt.Fprintf(os.Stderr, "verify --algo hpks-t: wrong key type: --pubkey holds '%s'; accepted: hpks, hpks-nl\n", lbl)
			hkxExit(1)
		}
		if len(ints) < 2 {
			die("verify", errors.New("malformed public key"))
		}
		nj := gfWidth(bytesToInt(ints[len(ints)-1]), "verify")
		if nj != n {
			fmt.Fprintf(os.Stderr, "verify: hpks-t public keys are %d-bit; %s is %d-bit\n", n, p, nj)
			hkxExit(1)
		}
		pk := new(big.Int).SetBytes(ints[0])
		if !GfPubIsValid(NewBitArray(n, pk)) {
			die("verify", errors.New("public key is the GF(2^n)* identity/zero element (rejected: degenerate key)"))
		}
		members = append(members, pk)
	}
	if expect, _ := HpkstAggregatePublickeys(members); expect.Cmp(Cagg) != 0 {
		fmt.Fprintln(os.Stderr, "verify: the signature's aggregate key is not the one --pubkey gives")
		fmt.Println("Verification FAILED")
		hkxExit(1)
	}

	msg := msgPad(inBytes, n/8)
	if HpkstVerify(Cagg, R, s, msg) {
		fmt.Println("Signature OK")
		hkxExit(0)
	} else {
		fmt.Println("Verification FAILED")
		hkxExit(1)
	}
}

func main() {
	// TODO #469: a bare call starts the shell only when stdin AND stdout are
	// terminals; otherwise it prints the usage on stderr and exits 2, as the
	// Python and C CLIs do (it exited 1 before v24.1.0).  `-i` /
	// `--interactive` alone asks for the shell.
	if len(os.Args) < 2 {
		if isTerminal(os.Stdin) && isTerminal(os.Stdout) {
			os.Exit(shellRun())
		}
		usage(os.Stderr)
		os.Exit(2)
	}
	if len(os.Args) == 2 && (os.Args[1] == "-i" || os.Args[1] == "--interactive") {
		os.Exit(shellRun())
	}
	os.Exit(runCLI(os.Args[1:]))
}

// runCLI is one CLI invocation on args (without the program name), returning
// its exit status: the one-shot path, and what each shell action runs in this
// process (TODO #471).  An exit inside goes through hkxExit.
func runCLI(args []string) int {
	if len(args) == 0 {
		usage(os.Stderr)
		return 2
	}
	if args[0] == "--help" || args[0] == "-h" {
		usage(os.Stdout)
		return 0
	}
	cmd  := args[0]
	rest := args[1:]
	switch cmd {
	case "genpkey":
		cmdGenpkey(rest)
	case "pkey":
		cmdPkey(rest)
	case "kex":
		cmdKex(rest)
	case "enc":
		cmdEnc(rest)
	case "dec":
		cmdDec(rest)
	case "sign":
		cmdSign(rest)
	case "verify":
		cmdVerify(rest)
	case "encfile":
		cmdEncfile(rest)
	case "decfile":
		cmdDecfile(rest)
	case "dgst":
		cmdDgst(rest)
	case "rand":
		cmdRand(rest)
	case "fpe":
		fpeRenamed()
	case "twk":
		cmdTwk(rest)
	case "oprf-blind":
		cmdOprfBlind(rest)
	case "oprf-eval":
		cmdOprfEval(rest)
	case "oprf-unblind":
		cmdOprfUnblind(rest)
	case "pake-register":
		cmdPakeRegister(rest)
	case "pake-demo":
		cmdPakeDemo(rest)
	case "threshold-commit":
		cmdThresholdCommit(rest)
	case "threshold-aggregate":
		cmdThresholdAggregate(rest)
	case "threshold-respond":
		cmdThresholdRespond(rest)
	case "threshold-combine":
		cmdThresholdCombine(rest)
	case "threshold-verify":
		cmdThresholdVerify(rest)
	case "cred-issue":
		cmdCredIssue(rest)
	case "cred-prove":
		cmdCredProve(rest)
	case "cred-verify":
		cmdCredVerify(rest)
	case "shell":
		cmdShell(rest)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage(os.Stderr)
		return 1
	}
	return 0
}
