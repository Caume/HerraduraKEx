/*  hello_herradura.go — Minimal Go integration example for the Herradura suite.
 *
 *  Build / run from the repo root:
 *    go run docs/examples/go/hello_herradura.go
 *
 *  Or from this directory if your GOPATH / module config points to the repo root:
 *    go run hello_herradura.go
 *
 *  The herradura package lives at herradurakex/herradura (see go.mod in the
 *  repo root).  Copy or vendor the herradura/ directory into your own module
 *  and adjust the import path to match your module name.
 *
 *  What to deploy (SECURITY.md is authoritative): HKEX-GF, classical HSKE and
 *  HPKS-Stern-F appear below for orientation and are rated demo-only / not for
 *  production.  The production-track path is HKEX-RNL for the key, then
 *  HSKE-NL-A3-AEAD (`hske-nla3 --aead` in the CLIs) for the data -- the last
 *  two sections.  Exits non-zero if any check fails.
 */

package main

import (
	"bytes"
	"fmt"
	"os"

	. "herradurakex/herradura"
)

var failed int

func check(ok bool, good, bad string) {
	if ok {
		fmt.Println("✓ " + good)
	} else {
		fmt.Println("✗ " + bad)
		failed++
	}
}

func main() {
	const n = 256
	iValue := n / 4
	rValue := 3 * n / 4

	// ── HKEX-GF: Diffie-Hellman over GF(2^256)* ─────────────────────────────
	fmt.Println("=== HKEX-GF key exchange ===")

	alicePriv := NewRandBitArray(n)
	bobPriv   := NewRandBitArray(n)
	g         := GfGenBA(n)

	alicePub := GfPow(g, alicePriv)
	bobPub   := GfPow(g, bobPriv)

	aliceShared := GfPow(bobPub, alicePriv)
	bobShared   := GfPow(alicePub, bobPriv)

	fmt.Printf("Alice shared: %x\n", aliceShared)
	fmt.Printf("Bob   shared: %x\n", bobShared)
	check(aliceShared.Equal(bobShared), "shared secrets agree", "shared secrets differ!")

	// ── HSKE: symmetric encryption with the derived shared key ───────────────
	fmt.Println("\n=== HSKE symmetric encryption ===")

	plaintext := NewRandBitArray(n)
	ciphertext := FscxRevolve(plaintext, aliceShared, iValue)
	recovered  := FscxRevolve(ciphertext, aliceShared, rValue)

	fmt.Printf("Plaintext : %x\n", plaintext)
	fmt.Printf("Ciphertext: %x\n", ciphertext)
	fmt.Printf("Recovered : %x\n", recovered)
	check(plaintext.Equal(recovered), "decryption correct", "decryption failed!")

	// ── HKEX-RNL: Ring-LWR key exchange (PQC-hardened) ───────────────────────
	// The RNL ring dimension is RnlN (1024), NOT the 256-bit key width used
	// above: n=256 is worth only ~32 Core-SVP bits (TODO #216/#223). The derived
	// key is still 256 bits — the ring is larger than the key it produces.
	rnlN := RnlN
	keyN := n
	fmt.Printf("\n=== HKEX-RNL (Ring-LWR, ring n=%d, key %d bits, q=%d) ===\n", rnlN, keyN, RnlQ)

	mBase  := RnlMPoly(rnlN)
	aRand  := RnlRandPoly(rnlN, RnlQ)
	mBlind := RnlPolyAdd(mBase, aRand, RnlQ)

	sA, CA := RnlKeygen(mBlind, rnlN, RnlQ, RnlP)
	sB, CB := RnlKeygen(mBlind, rnlN, RnlQ, RnlP)

	kA, hintA := RnlAgree(sA, CB, RnlQ, RnlP, RnlPP, rnlN, keyN, nil)
	kB, _      := RnlAgree(sB, CA, RnlQ, RnlP, RnlPP, rnlN, keyN, hintA)

	// KDF: seed = ROL(K, n/8); sk = NL-FSCX-v1(seed, K, n/4) — on the KEY width
	skA := NlFscxRevolveV1(kA.RotateLeft(keyN/8), kA, keyN/4)
	skB := NlFscxRevolveV1(kB.RotateLeft(keyN/8), kB, keyN/4)

	fmt.Printf("sk (Alice): %x\n", skA)
	fmt.Printf("sk (Bob)  : %x\n", skB)
	check(kA.Equal(kB), "Ring-LWR keys agree", "Ring-LWR key disagreement!")

	// ── HPKS-Stern-F: code-based signature (PQC) ─────────────────────────────
	fmt.Printf("\n=== HPKS-Stern-F (N=%d, t=%d, rounds=%d) ===\n",
		n, SdfT, SdfRounds)

	seed, e, syn := SternFKeygen(n)
	msg := NewRandBitArray(n)
	sig := HpksSternFSign(msg, e, seed, SdfRounds)

	check(HpksSternFVerify(msg, sig, seed, syn), "Stern-F signature verified", "Stern-F signature invalid!")

	// ── HSKE-NL-A3-AEAD: the recommended symmetric cipher (TODO #430) ────────
	// Encrypt-then-MAC over a counter keystream from NL-FSCX v3, keyed here
	// with the HKEX-RNL session key.  The nonce must be fresh for every
	// message under one key.
	fmt.Println("\n=== HSKE-NL-A3-AEAD (authenticated encryption) ===")

	pt := []byte("hello, Herradura")
	ad := []byte("header-v1")
	nonce := NewRandBitArray(n)
	ct, tag := HskeNla3AeadEncrypt(skA, nonce, ad, pt)
	got, ok := HskeNla3AeadDecrypt(skB, nonce, ad, ct, tag)
	check(ok && bytes.Equal(got, pt), "AEAD round-trip correct", "AEAD round-trip failed!")
	badCt := append([]byte{ct[0] ^ 1}, ct[1:]...)
	_, ok = HskeNla3AeadDecrypt(skB, nonce, ad, badCt, tag)
	check(!ok, "tampered ciphertext rejected", "tampered ciphertext accepted!")

	if failed > 0 {
		os.Exit(1)
	}
}
