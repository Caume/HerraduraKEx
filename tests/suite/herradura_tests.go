/*  Herradura KEx — Security & Performance Tests (Go) v1.9.91
    v1.9.91: test [45] — weak-key/malformed-input rejection: gfPubIsValid rejects the
            GF(2^n)* identity/zero element in HKEX-GF/HPKS/HPKE-style checked helpers, and
            HPKS-Stern-F rejects a corrupted syndrome (TODO #131).
    v1.9.77: HCRED test [44] — completeness, tamper/replay/split-witness rejection, issuer binding (TODO #128 Batch 4a).
    v1.9.63: ZKP-RNL test [21] structured cheats — wrong-key, tampered-w, perturbed-z rejection
            (C/Go parity with Python, TODO #94 item 2).
    v1.9.43: HPKS-T threshold Schnorr test [31] (TODO #98); benchmarks renumbered [32]–[43].
    v1.9.42: HPKS-WOTS-F / HPKS-XMSS-F test [30] (TODO #102); benchmarks renumbered [31]–[42].
    v1.9.35: HFSCX-256-DM finalization of Stern parity-matrix rows (TODO #88);
    v1.9.34: HDRBG test [29] — KAT, determinism, reseed separation, block limit (TODO #96);
            benchmarks renumbered [30]–[41].
    v1.9.33: HSKE-NL-AEAD test [28] — round-trip, tamper rejection, cross-language KAT (TODO #95);
            benchmarks renumbered [29]–[40].
    v1.9.11: ZKP-RNL + ZKP-NL security tests [20][21] and benchmarks [32][33] (TODO #77 Batch 7);
            benchmarks renumbered [22]-[33].
    v1.8.7: 32-bit benchmark columns; benchHpksSternF loops over all sizes (TODO #61 extension).
    v1.8.0: KDF domain constant (TODO #38) — RnlKdfSeed applied to all HSKE-NL-A1 and HKEX-RNL seed sites.
    v1.6.1: SternHash ds parameter (TODO #36).
    v1.5.27: refactored to import package herradura; added HFSCX-256 KAV test [17].
    v1.5.23: HPKS-Stern-F + HPKE-Stern-F tests [17][18] (now [18][19]).
    v1.5.22: CBD(eta=1) 4-coeffs/byte; test[14] n∈{32,64,128,256}.
    v1.5.18: code-based PQC; benchmarks renumbered.
    v1.5.0:  NL-FSCX PQC extension tests.
    v1.4.0:  HKEX-GF Schnorr/El Gamal tests.
    v1.3:    BitArray support.

    Copyright (C) 2024-2026 Omar Alejandro Herrera Reyna

    This program is free software: you can redistribute it and/or modify
    it under the terms of the MIT License or the GNU General Public License
    as published by the Free Software Foundation, either version 3 of the License,
    or (at your option) any later version.
*/

package main

import (
	. "herradurakex/herradura"
	"bufio"
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	mrand "math/rand"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Runtime limits
// ---------------------------------------------------------------------------

var (
	gRounds    int
	gBenchDur  time.Duration
	gTimeLimit time.Duration
)

func testRounds(defaultN int) int {
	if gRounds > 0 {
		return gRounds
	}
	return defaultN
}

func timeExceeded(t0 time.Time) bool {
	if gTimeLimit <= 0 {
		return false
	}
	return time.Since(t0) >= gTimeLimit
}

// capPoll polls the time cap at iteration i of a loop bounded by n: every
// mask+1 iterations, or EVERY iteration when the site requested no more than
// mask.  Without the second clause a site requesting fewer than mask+1
// iterations was never polled at all, so -t could not reach it however slow it
// ran (TODO #340).  The poll follows an iteration, so a truncated site still ran.
func capPoll(i, n, mask int, t0 time.Time) bool {
	return (i&mask == mask || n <= mask) && timeExceeded(t0)
}

// ---------------------------------------------------------------------------
// Test-local helpers
// ---------------------------------------------------------------------------

func newBA(size int, val *big.Int) *BitArray { return NewBitArray(size, val) }
func randBA(size int) *BitArray              { return NewRandBitArray(size) }

func iVal(size int) int { return size / 4 }
func rVal(size int) int { return size * 3 / 4 }

func gfOrd(size int) *big.Int {
	return new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(size)), big.NewInt(1))
}

var sizes    = []int{32, 64, 128, 256}
var gfSizes  = []int{32, 64, 128, 256}
var rnlSizes = []int{32, 64, 128, 256}

// bench times fn with a batch DERIVED from what one call costs (TODO #327).
//
// This used to be a 10-call warmup then a loop whose elapsed check came AFTER a
// 100-call batch -- a hard floor of 110 invocations that no time cap could
// reduce.  Measured on TODO #326's CI run (the Python twin of this helper): 66
// of 138 benchmark rows overshot a 0.05 s cap, the worst by 6683x, every one
// reading exactly 100 ops.  C does not have the defect: it has no shared helper
// and its benchmark loops carry eight hand-picked batch constants (1000 ... 2).
// Rather than copy a constant into a third place the batch is derived, which is
// what those eight encode by hand -- #294/#296's "there is a correct port, do
// not invent a fourth design", applied to a timing helper.
//
// RATES ARE PRESERVED; only the sample size moves.  An operation faster than the
// budget keeps batch 100 and warmup 10 exactly.
func bench(label string, fn func()) (ops int, elapsed time.Duration) {
	dur := gBenchDur
	// One timed probe call chooses the batch, and doubles as a warmup, so a
	// slow operation's floor is 3 calls rather than 110.
	probe := time.Now()
	fn()
	perCall := time.Since(probe)
	warm, batch := 10, 100
	if perCall > 0 && dur > 0 {
		batch = int(dur / (10 * perCall))
		if batch > 100 {
			batch = 100
		}
		if batch < 1 {
			batch = 1
		}
		warm = batch
		if warm > 10 {
			warm = 10
		}
	}
	for i := 0; i < warm; i++ {
		fn()
	}
	start := time.Now()
	for {
		for i := 0; i < batch; i++ {
			fn()
		}
		ops += batch
		elapsed = time.Since(start)
		if elapsed >= dur {
			break
		}
	}
	return
}

// fmtRate renders a rate in M, K or plain ops/sec (TODO #328).
//
// The plain branch was MISSING: everything below 1e6 printed in K units, so the
// harness's six slowest benchmarks -- Stern-F sign/verify at 256 bits, ZKP
// prove+verify at rounds=16 -- published "0.00 K ops/sec" for true rates of 0.36
// to 8.57 ops/sec.  Not imprecise but false: it reads as zero throughput.  Half
// the rows (23 of 46) were losing precision to K units.
//
// C's print_rate and Python's _bench have had all three branches all along, so
// Go was the outlier of three ports, and tools/check_rate_format.py now holds the
// three against each other statically -- a port dropping a branch fails without
// anyone running a benchmark.
//
// It also obstructed TODO #327's own measurement: an apparent 10x regression in
// that item's rate A/B was "0.01 K" against "0.00 K", i.e. 5.90 against 4.46
// ops/sec.
func fmtRate(ops int, elapsed time.Duration) string {
	rate := float64(ops) / elapsed.Seconds()
	if rate >= 1e6 {
		return fmt.Sprintf("%.2f M ops/sec", rate/1e6)
	}
	if rate >= 1e3 {
		return fmt.Sprintf("%.2f K ops/sec", rate/1e3)
	}
	return fmt.Sprintf("%.2f ops/sec", rate)
}

// SOpBA computes S_op(delta, r) = XOR_{i=0}^{r} Fscx^i(delta, 0).
func SOpBA(delta *BitArray, r int) *BitArray {
	acc  := NewZero(delta.Size())
	cur  := delta.Copy()
	zero := NewZero(delta.Size())
	for i := 0; i <= r; i++ {
		acc = acc.Xor(cur)
		cur = Fscx(cur, zero)
	}
	return acc
}

// hpkeSternFBruteForce32 decapsulates by enumerating all C(32,2)=496 weight-2 errors.
func hpkeSternFBruteForce32(seed *BitArray, ct *big.Int) (*BitArray, bool) {
	for i := 0; i < 32; i++ {
		for j := i + 1; j < 32; j++ {
			e := NewBitArray(32, new(big.Int))
			e.SetBit(i, 1)
			e.SetBit(j, 1)
			if SternSyndrome(seed, e).Cmp(ct) == 0 {
				return e, true
			}
		}
	}
	return nil, false
}

const sdfTestRounds = 4

// sdfBenchRounds matches C's SDF_TEST_ROUNDS=8 for benchmark [41] specifically,
// so throughput numbers are comparable across languages (TODO #146.C); the
// correctness tests [17]/[20] keep sdfTestRounds=4 for speed.
const sdfBenchRounds = 8

// ---------------------------------------------------------------------------
// Security tests — classical protocols [1-9]
// ---------------------------------------------------------------------------

func testHkexGFCorrectness() {
	fmt.Println("[1] HKEX-GF correctness: g^{ab} == g^{ba} in GF(2^n)*  [CLASSICAL]")
	for _, size := range gfSizes {
		g := GfGenBA(size)
		ok, N := 0, testRounds(1000)
		t0 := time.Now()
		for i := 0; i < N; i++ {
			a := randBA(size)
			b := randBA(size)
			C := GfPow(g, a)
			C2 := GfPow(g, b)
			if GfPow(C2, a).Cmp(GfPow(C, b)) == 0 {
				ok++
			}
			if capPoll(i, N, 7, t0) { N = i + 1; break }
		}
		status := "PASS"
		if ok != N { status = "FAIL" }
		fmt.Printf("    bits=%3d  %5d / %d correct  [%s]\n", size, ok, N, status)
	}
	fmt.Println()
}

func testAvalanche() {
	fmt.Println("[2] FSCX single-step linear diffusion (expected: exactly 3 bits per flip)  [CLASSICAL]")
	for _, size := range sizes {
		total := 0.0
		gmin := size + 1
		gmax := -1
		N := testRounds(1000)
		t0 := time.Now()
		for trial := 0; trial < N; trial++ {
			a := randBA(size)
			b := randBA(size)
			base := Fscx(a, b)
			for bit := 0; bit < size; bit++ {
				ap := a.FlipBit(bit)
				hd := Fscx(ap, b).Xor(base).Popcount()
				total += float64(hd)
				if hd < gmin { gmin = hd }
				if hd > gmax { gmax = hd }
			}
			if capPoll(trial, N, 63, t0) { N = trial + 1; break }
		}
		mean := total / (float64(N) * float64(size))
		status := "PASS"
		if mean < 2.9 || mean > 3.1 { status = "FAIL" }
		fmt.Printf("    bits=%3d  mean=%.2f (expected 3/%d)  min=%d  max=%d  [%s]\n",
			size, mean, size, gmin, gmax, status)
	}
	fmt.Println()
}

func testOrbitPeriod() {
	fmt.Println("[3] Orbit period: FSCX_REVOLVE cycles back to A  [CLASSICAL]")
	for _, size := range sizes {
		cntP, cntHP, other := 0, 0, 0
		cap := 2 * size
		N := testRounds(100)
		t0 := time.Now()
		for trial := 0; trial < N; trial++ {
			a := randBA(size)
			b := randBA(size)
			cur := Fscx(a, b)
			period := 1
			for !cur.Equal(a) && period < cap {
				cur = Fscx(cur, b)
				period++
			}
			if period == size { cntP++ } else if period == size/2 { cntHP++ } else { other++ }
			if capPoll(trial, N, 15, t0) { N = trial + 1; break }
		}
		status := "PASS"
		if other != 0 { status = "FAIL" }
		fmt.Printf("    bits=%3d  period=%d: %3d  period=%d: %3d  other: %d  [%s]\n",
			size, size, cntP, size/2, cntHP, other, status)
	}
	fmt.Println()
}

func testBitFrequency() {
	N := testRounds(10000)
	fmt.Printf("[4] Bit-frequency bias: %d FSCX outputs per size  [CLASSICAL]\n", N)
	for _, size := range sizes {
		counts := make([]int, size)
		nRun := 0
		t0 := time.Now()
		for trial := 0; trial < N; trial++ {
			nRun++
			a := randBA(size)
			b := randBA(size)
			out := Fscx(a, b)
			for bit := 0; bit < size; bit++ {
				if out.Bit(bit) == 1 { counts[bit]++ }
			}
			if capPoll(trial, N, 255, t0) { break }
		}
		var mn, mx, mean float64
		mn = 101.0; mx = -1.0
		for bit := 0; bit < size; bit++ {
			pct := float64(counts[bit]) / float64(nRun) * 100.0
			mean += pct
			if pct < mn { mn = pct }
			if pct > mx { mx = pct }
		}
		mean /= float64(size)
		// Sample-size-aware tolerance (TODO #233).  Each bit count is
		// Binomial(nRun, 1/2), so the per-bit percentage has sigma =
		// 50/sqrt(nRun) points.  The historical window was a hard +/-3, which
		// is 6 sigma at the default N=10000 -- but only 0.19 sigma once -r 2
		// or a -t truncation cuts nRun to 1000x fewer samples, so the check
		// failed on sample noise rather than on bias.  Keeping the 6-sigma
		// intent and letting the window follow nRun reproduces +/-3.00
		// exactly at N=10000 and stays sound below it; the union bound over
		// 32+64+128+256 = 480 bits puts the false-alarm rate near 1e-6 per
		// run.  Said 256+128+64 until TODO #321 audited it, dropping the
		// 32-bit size this loop sweeps -- too few union terms understates the
		// rate, i.e. the lenient direction (9.5e-7 against 8.8e-7).
		tol := 100.0
		if nRun > 0 { tol = 6.0 * 50.0 / math.Sqrt(float64(nRun)) }
		// At tol >= 50 the window spans the whole 0-100% range, so the check
		// cannot discriminate at all (nRun <= 36).  Say SKIP rather than
		// claim a PASS the samples do not support.
		status := "PASS"
		switch {
		case tol >= 50.0:
			status = "SKIP"
		case mn <= 50.0-tol || mx >= 50.0+tol:
			status = "FAIL"
		}
		fmt.Printf("    bits=%3d  min=%.2f%%  max=%.2f%%  mean=%.2f%%"+
			"  (tol +/-%.2f, N=%d)  [%s]\n",
			size, mn, mx, mean, tol, nRun, status)
	}
	fmt.Println()
}

func testHkexGFKeySensitivity() {
	fmt.Println("[5] HKEX-GF key sensitivity: flip 1 bit of a, measure HD of sk change  [CLASSICAL]")
	for _, size := range gfSizes {
		g := GfGenBA(size)
		total := 0.0
		N := testRounds(1000)
		t0 := time.Now()
		for i := 0; i < N; i++ {
			a := randBA(size)
			b := randBA(size)
			C2 := GfPow(g, b)
			sk1 := GfPow(C2, a)
			af := a.FlipBit(0)
			sk2 := GfPow(C2, af)
			diff := sk1.Xor(sk2)
			total += float64(diff.Popcount())
			if capPoll(i, N, 7, t0) { N = i + 1; break }
		}
		mean := total / float64(N)
		expected := size / 4
		status := "PASS"
		if mean < float64(expected) { status = "FAIL" }
		fmt.Printf("    bits=%3d  mean HD=%.2f (expected >=%d)  [%s]\n", size, mean, expected, status)
	}
	fmt.Println()
}

func testHkexGFEveResistance() {
	N := testRounds(1000)
	fmt.Printf("[6] HKEX-GF Eve resistance: S_op(C XOR C2, r) != sk for %d trials  [CLASSICAL]\n", N)
	for _, size := range gfSizes {
		g := GfGenBA(size)
		rv := rVal(size)
		successes := 0
		t0 := time.Now()
		for i := 0; i < N; i++ {
			a := randBA(size)
			b := randBA(size)
			C := GfPow(g, a)
			C2 := GfPow(g, b)
			realSk := GfPow(C2, a)
			delta := C.Xor(C2)
			eveGuess := SOpBA(delta, rv)
			if eveGuess.Equal(realSk) { successes++ }
			if capPoll(i, N, 7, t0) { N = i + 1; break }
		}
		status := "PASS"
		if successes != 0 { status = "FAIL" }
		fmt.Printf("    bits=%3d  %5d / %d Eve successes (expected 0)  [%s]\n", size, successes, N, status)
	}
	fmt.Println()
}

func testHpksSchnorrCorrectness() {
	fmt.Println("[7] HPKS Schnorr correctness: g^s · C^e == R  [CLASSICAL]")
	for _, size := range gfSizes {
		g := GfGenBA(size)
		iv := iVal(size)
		ok, N := 0, testRounds(1000)
		t0 := time.Now()
		for i := 0; i < N; i++ {
			a := randBA(size)
			cVal := GfPow(g, a)
			pt := randBA(size)
			k := randBA(size)
			rInt := GfPow(g, k)
			rB := rInt
			e := FscxRevolve(rB, pt, iv)
			s := k.SubModOrd(a.MulModOrd(e))
			lhs := GfMul(GfPow(g, s), GfPow(cVal, e))
			if lhs.Equal(rInt) { ok++ }
			if capPoll(i, N, 63, t0) { N = i + 1; break }
		}
		status := "PASS"
		if ok != N { status = "FAIL" }
		fmt.Printf("    bits=%3d  %4d / %d verified  [%s]\n", size, ok, N, status)
	}
	fmt.Println()
}

func testHpksSchnorrEveResistance() {
	fmt.Println("[8] HPKS Schnorr Eve resistance: random forgery attempts fail  [CLASSICAL]")
	for _, size := range gfSizes {
		g := GfGenBA(size)
		iv := iVal(size)
		wins, N := 0, testRounds(1000)
		t0 := time.Now()
		for i := 0; i < N; i++ {
			a := randBA(size)
			cVal := GfPow(g, a)
			decoy := randBA(size)
			rEve := GfPow(g, randBA(size))
			eEve := FscxRevolve(rEve, decoy, iv)
			sEve := randBA(size)
			lhs := GfMul(GfPow(g, sEve), GfPow(cVal, eEve))
			if lhs.Equal(rEve) { wins++ }
			if capPoll(i, N, 63, t0) { N = i + 1; break }
		}
		status := "PASS"
		if wins != 0 { status = "FAIL" }
		fmt.Printf("    bits=%3d  %4d / %d Eve wins (expected 0)  [%s]\n", size, wins, N, status)
	}
	fmt.Println()
}

func testHpkeRoundTrip() {
	fmt.Println("[9] HPKE encrypt+decrypt correctness (El Gamal + FscxRevolve)  [CLASSICAL]")
	for _, size := range gfSizes {
		g := GfGenBA(size)
		iv := iVal(size)
		rv := rVal(size)
		ok, N := 0, testRounds(1000)
		t0 := time.Now()
		for i := 0; i < N; i++ {
			a := randBA(size)
			pt := randBA(size)
			cVal := GfPow(g, a)
			r := randBA(size)
			rVal2 := GfPow(g, r)
			encKey := GfPow(cVal, r)
			E := FscxRevolve(pt, encKey, iv)
			decKey := GfPow(rVal2, a)
			D := FscxRevolve(E, decKey, rv)
			if D.Equal(pt) { ok++ }
			if capPoll(i, N, 63, t0) { N = i + 1; break }
		}
		status := "PASS"
		if ok != N { status = "FAIL" }
		fmt.Printf("    bits=%3d  %4d / %d decrypted  [%s]\n", size, ok, N, status)
	}
	fmt.Println()
}

// ---------------------------------------------------------------------------
// Security tests — PQC extension [10-16]
// ---------------------------------------------------------------------------

func testNlFscxV1Nonlinearity() {
	fmt.Println("[10] NL-FSCX v1 non-linearity and aperiodicity  [PQC-EXT]")
	for _, size := range sizes {
		zero := NewBitArray(size, new(big.Int))
		N1, N2 := testRounds(1000), testRounds(200)
		violations := 0
		t0 := time.Now()
		for i := 0; i < N1; i++ {
			A := randBA(size); B := randBA(size)
			linPred := Fscx(A, zero).Xor(NlFscxV1(zero, B))
			if !NlFscxV1(A, B).Equal(linPred) { violations++ }
			if capPoll(i, N1, 63, t0) { N1 = i + 1; break }
		}
		cap := 4 * size
		noPeriod := 0
		t0 = time.Now()
		for i := 0; i < N2; i++ {
			A := randBA(size); B := randBA(size)
			cur := NlFscxV1(A, B)
			found := false
			for j := 1; j < cap; j++ {
				cur = NlFscxV1(cur, B)
				if cur.Equal(A) { found = true; break }
			}
			if !found { noPeriod++ }
			if capPoll(i, N2, 31, t0) { N2 = i + 1; break }
		}
		status := "PASS"
		if violations != N1 || noPeriod < N2*95/100 { status = "FAIL" }
		fmt.Printf("    bits=%3d  linearity violations=%d/%d  no-period=%d/%d  [%s]\n",
			size, violations, N1, noPeriod, N2, status)
	}
	fmt.Println()
}

func testNlFscxV2BijectiveInverse() {
	fmt.Println("[11] NL-FSCX v2 bijectivity and exact inverse  [PQC-EXT]")
	for _, size := range sizes {
		N1, N2, N3 := testRounds(500), testRounds(1000), testRounds(500)
		nonBij := 0
		t0 := time.Now()
		for i := 0; i < N1; i++ {
			B := randBA(size)
			seen := make(map[string]uint64)
			samples := 256
			if size < 8 { samples = 1 << uint(size) }
			for j := 0; j < samples; j++ {
				A := randBA(size)
				out := NlFscxV2(A, B).Hex()
				if prev, ok := seen[out]; ok && prev != A.LowUint64() { nonBij++; break }
				seen[out] = A.LowUint64()
			}
			if capPoll(i, N1, 63, t0) { N1 = i + 1; break }
		}
		invOk := 0
		t0 = time.Now()
		for i := 0; i < N2; i++ {
			A := randBA(size); B := randBA(size)
			if NlFscxV2Inv(NlFscxV2(A, B), B).Equal(A) { invOk++ }
			if capPoll(i, N2, 63, t0) { N2 = i + 1; break }
		}
		zero := NewBitArray(size, new(big.Int))
		nlOk := 0
		t0 = time.Now()
		for i := 0; i < N3; i++ {
			A := randBA(size); B := randBA(size)
			linPred := Fscx(A, zero).Xor(NlFscxV2(zero, B))
			if !NlFscxV2(A, B).Equal(linPred) { nlOk++ }
			if capPoll(i, N3, 63, t0) { N3 = i + 1; break }
		}
		status := "PASS"
		if nonBij != 0 || invOk != N2 || nlOk < N3*98/100 { status = "FAIL" }
		fmt.Printf("    bits=%3d  collisions=%d/%d  inv=%d/%d  nonlinear=%d/%d  [%s]\n",
			size, nonBij, N1, invOk, N2, nlOk, N3, status)
	}
	fmt.Println()
}

func testHskeNlA1Correctness() {
	fmt.Println("[12] HSKE-NL-A1 counter-mode correctness: D == P  [PQC-EXT]")
	for _, size := range sizes {
		iv := 3 * size / 4 // 3n/4 since v10.0.0 (TODO #347)
		ok, N := 0, testRounds(1000)
		t0 := time.Now()
		for trial := 0; trial < N; trial++ {
			K := randBA(size); nonce := randBA(size); P := randBA(size)
			base := K.Xor(nonce)
			ctr := int64(trial % (1 << 16))
			bCtr := base.XorUint(uint64(ctr))
			ks := NlFscxRevolveV1(RnlKdfSeed(base), bCtr, iv)
			C := P.Xor(ks)
			D := C.Xor(ks)
			if D.Equal(P) { ok++ }
			if capPoll(trial, N, 63, t0) { N = trial + 1; break }
		}
		status := "PASS"
		if ok != N { status = "FAIL" }
		fmt.Printf("    bits=%3d  %4d / %d correct  [%s]\n", size, ok, N, status)
	}
	fmt.Println()
}

func testHskeNlA2Correctness() {
	fmt.Println("[13] HSKE-NL-A2 revolve-mode correctness: D == P  [PQC-EXT]")
	for _, size := range sizes {
		rv := rVal(size)
		ok, N := 0, testRounds(50)
		t0 := time.Now()
		for i := 0; i < N; i++ {
			K := randBA(size); P := randBA(size)
			E := NlFscxRevolveV2(P, K, rv)
			D := NlFscxRevolveV2Inv(E, K, rv)
			if D.Equal(P) { ok++ }
			if capPoll(i, N, 15, t0) { N = i + 1; break }
		}
		status := "PASS"
		if ok != N { status = "FAIL" }
		fmt.Printf("    bits=%3d  %3d / %d correct  [%s]\n", size, ok, N, status)
	}
	fmt.Println()
}

func testHkexRnlCorrectness() {
	fmt.Println("[14] HKEX-RNL key agreement: K_raw_A == K_raw_B / sk_A == sk_B  [PQC-EXT]")
	fmt.Printf("     (ring sizes %v; Peikert reconciliation -- expect 100%% agreement)\n", rnlSizes)
	for _, nRnl := range rnlSizes {
		mBase := RnlMPoly(nRnl)
		okRaw, okSk := 0, 0
		trials := testRounds(200)
		t0 := time.Now()
		for i := 0; i < trials; i++ {
			aRand  := RnlRandPoly(nRnl, RnlQ)
			mBlind := RnlPolyAdd(mBase, aRand, RnlQ)
			sA, CA := RnlKeygen(mBlind, nRnl, RnlQ, RnlP)
			sB, CB := RnlKeygen(mBlind, nRnl, RnlQ, RnlP)
			KA, hintA := RnlAgree(sA, CB, RnlQ, RnlP, RnlPP, nRnl, nRnl, nil)
			KB, _     := RnlAgree(sB, CA, RnlQ, RnlP, RnlPP, nRnl, nRnl, hintA)
			if KA.Equal(KB) { okRaw++ }
			skA := NlFscxRevolveV1(RnlKdfSeed(KA), KA, nRnl/4)
			skB := NlFscxRevolveV1(RnlKdfSeed(KB), KB, nRnl/4)
			if skA.Equal(skB) { okSk++ }
			if capPoll(i, trials, 15, t0) { trials = i + 1; break }
		}
		status := "PASS"
		if okRaw < trials { status = "FAIL" }
		fmt.Printf("    n=%3d  raw agree=%d/%d  sk agree=%d/%d  [%s]\n",
			nRnl, okRaw, trials, okSk, trials, status)
	}
	fmt.Println()
}

func testHpksNlCorrectness() {
	fmt.Println("[15] HPKS-NL correctness: g^s · C^e == R (HFSCX-256-DS challenge)  [PQC-EXT]")
	for _, size := range gfSizes {
		g := GfGenBA(size)
		ok, N := 0, testRounds(1000)
		t0 := time.Now()
		for i := 0; i < N; i++ {
			a := randBA(size)
			cVal := GfPow(g, a)
			pt := randBA(size)
			k := randBA(size)
			rInt := GfPow(g, k)
			rB := rInt
			e := HpksNlChallenge(rB, pt)
			s := k.SubModOrd(a.MulModOrd(e))
			lhs := GfMul(GfPow(g, s), GfPow(cVal, e))
			if lhs.Equal(rInt) { ok++ }
			if capPoll(i, N, 63, t0) { N = i + 1; break }
		}
		status := "PASS"
		if ok != N { status = "FAIL" }
		fmt.Printf("    bits=%3d  %4d / %d verified  [%s]\n", size, ok, N, status)
	}
	fmt.Println()
}

func testHpkeNlCorrectness() {
	fmt.Println("[16] HPKE-NL correctness: D == P (NL-FSCX v2 encrypt/decrypt)  [PQC-EXT]")
	for _, size := range gfSizes {
		g := GfGenBA(size)
		iv := iVal(size)
		ok, N := 0, testRounds(200)
		t0 := time.Now()
		for i := 0; i < N; i++ {
			a := randBA(size); pt := randBA(size)
			cVal := GfPow(g, a)
			r := randBA(size)
			rInt := GfPow(g, r)
			encKey := GfPow(cVal, r)
			E := NlFscxRevolveV2(pt, encKey, iv)
			decKey := GfPow(rInt, a)
			D := NlFscxRevolveV2Inv(E, decKey, iv)
			if D.Equal(pt) { ok++ }
			if capPoll(i, N, 31, t0) { N = i + 1; break }
		}
		status := "PASS"
		if ok != N { status = "FAIL" }
		fmt.Printf("    bits=%3d  %3d / %d decrypted  [%s]\n", size, ok, N, status)
	}
	fmt.Println()
}

// ---------------------------------------------------------------------------
// Security test — HFSCX-256 hash known-answer vectors [19]
// ---------------------------------------------------------------------------

func testHfscx256KAV() {
	fmt.Println("[19] HFSCX-256-DM known-answer vectors  [NL-FSCX HASH]")
	expEmpty := []byte{
		0xd7, 0x92, 0xdc, 0x35, 0x81, 0x0d, 0x35, 0xb9,
		0xce, 0xef, 0x7c, 0x76, 0x9e, 0x3e, 0x4f, 0x04,
		0x2e, 0x68, 0x7c, 0x92, 0x48, 0x4a, 0x26, 0x20,
		0x4f, 0x73, 0x33, 0xc5, 0xc9, 0xb7, 0xdf, 0x46,
	}
	expA := []byte{
		0xb6, 0xe2, 0x03, 0x7c, 0xb2, 0xbf, 0xf0, 0x5a,
		0xd2, 0x87, 0xa8, 0x81, 0x57, 0xb3, 0xb0, 0xd5,
		0xca, 0x8a, 0x88, 0x05, 0xa3, 0x66, 0x5d, 0xe7,
		0x89, 0xb7, 0x00, 0x98, 0xe1, 0xf3, 0x70, 0x38,
	}
	exp33A := []byte{
		0x49, 0x37, 0xfb, 0x75, 0x2f, 0x6e, 0x58, 0x6b,
		0x49, 0x56, 0x4e, 0x35, 0xcf, 0x34, 0x88, 0x1a,
		0x26, 0xd1, 0x10, 0xfc, 0x85, 0xf3, 0x67, 0x11,
		0x9c, 0x90, 0xe1, 0xf4, 0x80, 0x0c, 0x09, 0xeb,
	}
	type kav struct {
		msg    []byte
		label  string
		expect []byte
	}
	tests := []kav{
		{[]byte{}, "empty", expEmpty},
		{[]byte{0x61}, "0x61", expA},
		{bytes.Repeat([]byte{'A'}, 33), "33×A", exp33A},
	}
	pass := true
	for _, tc := range tests {
		got := Hfscx256(tc.msg, nil)
		ok := bytes.Equal(got, tc.expect)
		if !ok { pass = false }
		lbl := "OK"
		if !ok { lbl = "FAIL" }
		fmt.Printf("    %-8s : %x  [%s]\n", tc.label, got, lbl)
	}
	status := "PASS"
	if !pass { status = "FAIL" }
	fmt.Printf("    [%s]\n\n", status)
}

// ---------------------------------------------------------------------------
// Security tests — Code-Based PQC (Stern-F) [17-18]
// ---------------------------------------------------------------------------

func testHpksSternFCorrectness() {
	fmt.Printf("[17] HPKS-Stern-F correctness: sign+verify  (N=256, t=16, rounds=%d)  [CODE-BASED PQC]\n", sdfTestRounds)
	N := testRounds(3)
	ok := 0
	t0 := time.Now()
	for i := 0; i < N; i++ {
		seed, e, syn := SternFKeygen(256)
		msg := randBA(256)
		sig := HpksSternFSign(msg, e, seed, sdfTestRounds)
		if HpksSternFVerify(msg, sig, seed, syn) {
			ok++
		}
		if timeExceeded(t0) { N = i + 1; break }
	}
	status := "PASS"
	if ok != N { status = "FAIL" }
	fmt.Printf("    %d / %d verified  [%s]\n\n", ok, N, status)
}

func testHpkeSternFCorrectness() {
	fmt.Println("[18] HPKE-Stern-F correctness: encap+decap  (n=32, t=2, brute-force)  [CODE-BASED PQC]")
	N := testRounds(20)
	ok := 0
	// A weight-2 code of length 32 with a 16-bit syndrome is NOT uniquely
	// decodable: C(32,2)=496 error vectors land in 2^16 syndromes, so the
	// birthday model predicts ~1.87 colliding pairs per key and 43% of keys
	// carry at least one.  Measured over 5000 keys: 0.76% of weight-2 vectors
	// share a syndrome and 0.38% decode to a different e' -- which made this
	// line report [FAIL] on 7.4% of runs, a failure nothing propagated until
	// TODO #233 added the exit gate.  Brute force is not wrong when it returns
	// the other preimage; the parameters are simply ambiguous, so those trials
	// are counted and reported separately rather than scored.
	ambiguous, bad := 0, 0
	t0 := time.Now()
	for i := 0; i < N; i++ {
		seed   := randBA(32)
		ePrime := SternRandError(32, 2)
		ct     := SternSyndrome(seed, ePrime)
		K      := SternHash(4, seed, ePrime)
		eDec, found := hpkeSternFBruteForce32(seed, ct)
		switch {
		case found && K.Equal(SternHash(4, seed, eDec)):
			ok++
		case found && !eDec.Equal(ePrime):
			// A decode that returns a *different* weight-t preimage of the
			// same syndrome is the code being ambiguous, not the decoder
			// being wrong.
			ambiguous++
		default:
			// Anything else -- including no preimage at all, which cannot
			// happen since ePrime is one -- is a real failure.
			bad++
		}
		if timeExceeded(t0) { N = i + 1; break }
	}
	status := "PASS"
	if bad != 0 { status = "FAIL" }
	plural := "s"
	if ambiguous == 1 { plural = "" }
	fmt.Printf("    %d / %d decapsulated  (%d ambiguous syndrome%s, not a failure)  [%s]\n\n",
		ok, N, ambiguous, plural, status)
}

func testHpksSternRingCorrectness() {
	// TODO #415: one Stern proof over the ring's block-diagonal statement.  The
	// accept-control is the honest verify; the ring is also verified reversed
	// (the signature binds the canonical ring, not the order given).  Refused:
	// the signature on another message, with one byte flipped, and a sign
	// attempt with another member's secret.
	fmt.Printf("[20] HPKS-Ring: one Stern proof over the ring, k=3, N=256, rounds=%d  [CODE-BASED RING SIG]\n", sdfTestRounds)
	N := testRounds(3)
	ok, ord, other, tam, wrong := 0, 0, 0, 0, 0
	t0 := time.Now()
	for i := 0; i < N; i++ {
		const ringK = 3
		ring := make([]RingMember, ringK)
		rev := make([]RingMember, ringK)
		rE := make([][]byte, ringK)
		for ki := 0; ki < ringK; ki++ {
			seed, e, syn := SternFKeygen(256)
			ring[ki] = RingMember{Seed: seed.Bytes(), Syndrome: SternSyndromeBE(syn, 256)}
			rE[ki] = e.Bytes()
		}
		for ki := range ring {
			rev[ki] = ring[ringK-1-ki]
		}
		msg := randBA(256).Bytes()
		j := i % ringK
		sig, err := HpksSternRingSign(msg, rE[j], j, ring, 256, sdfTestRounds)
		if err == nil && HpksSternRingVerify(msg, sig, ring, 256, sdfTestRounds) {
			ok++
			if HpksSternRingVerify(msg, sig, rev, 256, sdfTestRounds) {
				ord++
			}
			msg[0] ^= 1
			if !HpksSternRingVerify(msg, sig, ring, 256, sdfTestRounds) {
				other++
			}
			msg[0] ^= 1
			sig[len(sig)/2] ^= 0x01
			if !HpksSternRingVerify(msg, sig, ring, 256, sdfTestRounds) {
				tam++
			}
		}
		if _, err := HpksSternRingSign(msg, rE[(j+1)%ringK], j, ring, 256, sdfTestRounds); err != nil {
			wrong++
		}
		if timeExceeded(t0) { N = i + 1; break }
	}
	status := "PASS"
	if ok != N || ord != N || other != N || tam != N || wrong != N { status = "FAIL" }
	fmt.Printf("    %d / %d ring-verified, %d / %d in reversed order; refused: %d / %d other message, "+
		"%d / %d tampered, %d / %d wrong secret  [%s]\n\n", ok, N, ord, N, other, N, tam, N, wrong, N, status)
}

// ---------------------------------------------------------------------------
// Performance benchmarks [28-39]
// ---------------------------------------------------------------------------

func benchFscx() {
	fmt.Println("[32] FSCX throughput  [CLASSICAL]")
	for _, size := range sizes {
		a := randBA(size)
		b := randBA(size)
		ops, elapsed := bench(fmt.Sprintf("bits=%3d", size), func() {
			a = Fscx(a, b)
		})
		fmt.Printf("    bits=%3d                          : %s  (%d ops in %.2fs)\n",
			size, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	}
	fmt.Println()
}

func benchHkexGFPow() {
	fmt.Println("[33] HKEX-GF gf_pow throughput  [CLASSICAL]")
	for _, size := range gfSizes {
		g := GfGenBA(size)
		a := randBA(size)
		ops, elapsed := bench("", func() {
			GfPow(g, a)
		})
		fmt.Printf("    bits=%3d  gf_pow(g, a)             : %s  (%d ops in %.2fs)\n",
			size, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	}
	fmt.Println()
}

func benchHkexHandshake() {
	fmt.Println("[34] HKEX-GF full handshake (4 GfPow calls)  [CLASSICAL]")
	for _, size := range gfSizes {
		g := GfGenBA(size)
		ops, elapsed := bench("", func() {
			a := randBA(size)
			b := randBA(size)
			C  := GfPow(g, a)
			C2 := GfPow(g, b)
			_ = GfPow(C2, a)
			_ = GfPow(C, b)
		})
		fmt.Printf("    bits=%3d                          : %s  (%d ops in %.2fs)\n",
			size, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	}
	fmt.Println()
}

func benchHskeRoundTrip() {
	fmt.Println("[35] HSKE round-trip: encrypt+decrypt  [CLASSICAL]")
	for _, size := range sizes {
		iv   := iVal(size)
		rv   := rVal(size)
		sink := randBA(size)
		ops, elapsed := bench("", func() {
			pt  := randBA(size)
			key := randBA(size)
			enc := FscxRevolve(pt, key, iv)
			dec := FscxRevolve(enc, key, rv)
			sink = sink.Xor(dec.Xor(pt))
		})
		fmt.Printf("    bits=%3d                          : %s  (%d ops in %.2fs)\n",
			size, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	}
	fmt.Println()
}

func benchHpkeRoundTrip() {
	fmt.Println("[36] HPKE encrypt+decrypt round-trip (El Gamal + FscxRevolve)  [CLASSICAL]")
	for _, size := range gfSizes {
		g    := GfGenBA(size)
		iv   := iVal(size)
		rv   := rVal(size)
		sink := randBA(size)
		ops, elapsed := bench("", func() {
			a      := randBA(size)
			pt     := randBA(size)
			cVal   := GfPow(g, a)
			r      := randBA(size)
			rVal2  := GfPow(g, r)
			encKey := GfPow(cVal, r)
			E      := FscxRevolve(pt, encKey, iv)
			decKey := GfPow(rVal2, a)
			D      := FscxRevolve(E, decKey, rv)
			sink = sink.Xor(D)
		})
		fmt.Printf("    bits=%3d                          : %s  (%d ops in %.2fs)\n",
			size, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	}
	fmt.Println()
}

func benchNlFscxRevolve() {
	fmt.Println("[37] NL-FSCX v1 revolve throughput (n/4 steps)  [PQC-EXT]")
	for _, size := range sizes {
		iv := iVal(size)
		a  := randBA(size)
		b  := randBA(size)
		ops, elapsed := bench("", func() {
			a = NlFscxRevolveV1(a, b, iv)
		})
		fmt.Printf("    bits=%3d  v1 n/4 steps             : %s  (%d ops in %.2fs)\n",
			size, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	}
	fmt.Println("[35b] NL-FSCX v2 revolve+inv throughput (r_val steps)  [PQC-EXT]")
	for _, size := range sizes {
		rv := rVal(size)
		a  := randBA(size)
		b  := randBA(size)
		ops, elapsed := bench("", func() {
			E := NlFscxRevolveV2(a, b, rv)
			a = NlFscxRevolveV2Inv(E, b, rv)
		})
		fmt.Printf("    bits=%3d  v2 enc+dec r_val         : %s  (%d ops in %.2fs)\n",
			size, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	}
	fmt.Println()
}

func benchHskeNlA1RoundTrip() {
	fmt.Println("[38] HSKE-NL-A1 counter-mode throughput  [PQC-EXT]")
	for _, size := range sizes {
		iv   := 3 * size / 4 // 3n/4 since v10.0.0 (TODO #347)
		sink := randBA(size)
		ops, elapsed := bench("", func() {
			K     := randBA(size)
			nonce := randBA(size)
			base  := K.Xor(nonce)
			P     := randBA(size)
			bCtr  := base.Copy()
			ks    := NlFscxRevolveV1(RnlKdfSeed(base), bCtr, iv)
			sink = sink.Xor(P.Xor(ks))
		})
		fmt.Printf("    bits=%3d                          : %s  (%d ops in %.2fs)\n",
			size, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	}
	fmt.Println()
}

func benchHskeNlA2RoundTrip() {
	fmt.Println("[39] HSKE-NL-A2 revolve-mode round-trip  [PQC-EXT]")
	for _, size := range sizes {
		rv   := rVal(size)
		sink := randBA(size)
		ops, elapsed := bench("", func() {
			K := randBA(size)
			P := randBA(size)
			E := NlFscxRevolveV2(P, K, rv)
			sink = sink.Xor(NlFscxRevolveV2Inv(E, K, rv))
		})
		fmt.Printf("    bits=%3d                          : %s  (%d ops in %.2fs)\n",
			size, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	}
	fmt.Println()
}

func benchHkexRnlHandshake() {
	fmt.Println("[40] HKEX-RNL handshake throughput  [PQC-EXT]")
	fmt.Printf("     (ring sizes %v; NTT O(n log n) per exchange)\n", rnlSizes)
	for _, nRnl := range rnlSizes {
		mBase := RnlMPoly(nRnl)
		ops, elapsed := bench("", func() {
			aRand  := RnlRandPoly(nRnl, RnlQ)
			mBlind := RnlPolyAdd(mBase, aRand, RnlQ)
			sA, CA := RnlKeygen(mBlind, nRnl, RnlQ, RnlP)
			sB, CB := RnlKeygen(mBlind, nRnl, RnlQ, RnlP)
			_, hintA := RnlAgree(sA, CB, RnlQ, RnlP, RnlPP, nRnl, nRnl, nil)
			_, _     = RnlAgree(sB, CA, RnlQ, RnlP, RnlPP, nRnl, nRnl, hintA)
		})
		fmt.Printf("    n=%3d  full exchange             : %s  (%d ops in %.2fs)\n",
			nRnl, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	}
	fmt.Println()
}

func benchHpksSternF() {
	fmt.Printf("[41] HPKS-Stern-F sign+verify throughput  (N=n, rounds=%d)  [CODE-BASED PQC]\n", sdfBenchRounds)
	for _, size := range sizes {
		seed, e, syn := SternFKeygen(size)
		msg := randBA(size)
		ops, elapsed := bench("", func() {
			sig := HpksSternFSign(msg, e, seed, sdfBenchRounds)
			HpksSternFVerify(msg, sig, seed, syn)
		})
		fmt.Printf("    bits=%3d  sign+verify              : %s  (%d ops in %.2fs)\n",
			size, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	}
	fmt.Println()
}

// ---------------------------------------------------------------------------
// Security tests [21]-[22]: ZKP-RNL and ZKP-NL
// ---------------------------------------------------------------------------

var zkpMsg  = []byte("Herradura ZKP test")
var zkpMsg2 = []byte("Herradura ZKP tamper")

func testZkpRnlCorrectness() {
	fmt.Println("[21] ZKP-RNL Sigma-protocol completeness + tamper-rejection  [PQC-EXT]")
	zkpRnlSizes := []int{32, 256}
	fsAny := false
	for _, n := range zkpRnlSizes {
		N := testRounds(5)
		okVerify, okTamper := 0, 0
		okWrongkey, okWtamper, okZtamper := 0, 0, 0
		// THE TWO FIAT-SHAMIR-BINDING CHEATS GET THEIR OWN WIDTH (TODO #330).
		// okTamper (verify under a different message) and okWtamper (verify
		// against a tampered commitment) both require the verifier's
		// RECOMPUTED challenge to DIFFER, so each turns on a CHALLENGE
		// COLLISION -- and the challenge is a weight-t signed sparse
		// polynomial, so its space is comb(n, t) * 2^t: 575 360 at n = 32,
		// t = 4, against about 2^96 at n = 256, t = 16.  At n = 32 that is
		// 1/575360 per trial per case, which is exactly the 8.7e-6 TODO #321
		// recorded for the w case after taking this row off `exact` -- and the
		// MESSAGE case, which that record did not cover, FIRED in CI.
		// ON A COLLISION THE VERIFIER IS RIGHT TO ACCEPT: the proof genuinely
		// is valid for the second message, so scoring the accept as a
		// rejection failure scores the verifier for being correct.  Measured
		// witness at a reduced t = 1, where the space is 64: 28 wrong-message
		// accepts in 2000 trials, 28 challenge collisions, and the two sets
		// were THE SAME 28 -- exactly, no exceptions.
		// The remedy is TODO #310's for [53] ("give it its own round count") on
		// the WIDTH axis, and it adopts the port that was already right:
		// SelfTest.java's [30] runs at n = 256 only and so never had the
		// defect (#294's and #296's precedent).  The other two cheats are exact
		// at BOTH widths and stay at both: wrongkey and zTamper are caught by
		// the residual-norm check, where the perturbation is full-range garbage
		// in every coefficient, about 1e-93 over n of them.  A case that did
		// not run keeps its OWN denominator so it cannot be scored (TODO #291).
		fsBound := n >= 256
		NFs := 0
		if fsBound {
			fsAny = true
		}
		t0 := time.Now()
		mBase := RnlMPoly(n)
		for i := 0; i < N; i++ {
			aRand  := RnlRandPoly(n, RnlQ)
			mBlind := RnlPolyAdd(mBase, aRand, RnlQ)
			s, C   := RnlKeygen(mBlind, n, RnlQ, RnlP)
			w, c, z, err := RnlSigmaSign(s, mBlind, C, n, zkpMsg)
			// An exhausted rejection limit is a legitimate signer outcome, not
			// a wrong answer, so the trial is EXCLUDED from the denominator
			// rather than counted against it (TODO #316).  This was N = i + 1,
			// which left okVerify == i against N == i + 1 and scored any
			// exhaustion as a FAILING build.  N == 0 is guarded at the verdict:
			// a run that completed no trial asserted nothing (TODO #291).
			if err != nil { N = i; break }
			if RnlSigmaVerify(mBlind, C, n, zkpMsg, w, c, z) {
				okVerify++
			}
			if fsBound {
				NFs++
				if !RnlSigmaVerify(mBlind, C, n, zkpMsg2, w, c, z) {
					okTamper++
				}
			}
			// Structured cheats (TODO #94 item 2 — C/Go parity):
			// (a) wrong-key witness: honest signer run with a fresh s' != s
			//     against the original public key C — must not verify.
			s2, _ := RnlKeygen(mBlind, n, RnlQ, RnlP)
			w2, c2, z2, err2 := RnlSigmaSign(s2, mBlind, C, n, zkpMsg)
			if err2 != nil {
				okWrongkey++ // rejection-limit on a wrong key is also a reject
			} else if !RnlSigmaVerify(mBlind, C, n, zkpMsg, w2, c2, z2) {
				okWrongkey++
			}
			// (b) tampered commitment w — must fail Fiat-Shamir re-derivation.
			if fsBound {
				wT := append([]int(nil), w...)
				wT[0]++
				if !RnlSigmaVerify(mBlind, C, n, zkpMsg, wT, c, z) {
					okWtamper++
				}
			}
			// (c) perturbed response z (FS check still passes; the residual
			//     norm check must catch it).
			zT := append([]int(nil), z...)
			zT[0]++
			if !RnlSigmaVerify(mBlind, C, n, zkpMsg, w, c, zT) {
				okZtamper++
			}
			if timeExceeded(t0) { N = i + 1; break }
		}
		expFs := 0
		if fsBound {
			expFs = N
		}
		status := "PASS"
		if N <= 0 || okVerify != N || okWrongkey != N || okZtamper != N ||
			okTamper != NFs || okWtamper != NFs || NFs != expFs {
			status = "FAIL"
		}
		// A skipped case prints n/a rather than 0/0, so "did not run" and "ran
		// and scored zero" are distinguishable in the output as well as in the
		// verdict (TODO #291).
		tbuf, wbuf := "n/a", "n/a"
		if fsBound {
			tbuf = fmt.Sprintf("%d/%d", okTamper, NFs)
			wbuf = fmt.Sprintf("%d/%d", okWtamper, NFs)
		}
		fmt.Printf("    n=%3d  verify=%d/%d  tamper_reject=%s"+
			"  wrongkey_reject=%d/%d  w_tamper=%s  z_tamper=%d/%d  [%s]\n",
			n, okVerify, N, tbuf, okWrongkey, N, wbuf,
			okZtamper, N, status)
	}
	// THE POSITIVE HALF OF THE WIDTH GATE (TODO #330).  Skipping the two
	// Fiat-Shamir cheats where the challenge space makes them sampled is only
	// sound while SOME width still runs them; widening the gate to skip
	// everywhere would otherwise satisfy every assertion above by asserting
	// nothing, which is TODO #234's vacuous pass.
	if !fsAny {
		fmt.Println("    no width ran the Fiat-Shamir binding cheats, so this " +
			"test asserted nothing about message or commitment binding  [FAIL]")
	}
	fmt.Println()
}

func testZkpNlCorrectness() {
	fmt.Println("[22] ZKP-NL (ZKBoo) completeness + tamper-rejection  [PQC-EXT]")
	zkpNlSizes  := []int{32, 64}
	zkpNlRounds := 16
	for _, n := range zkpNlSizes {
		N := testRounds(5)
		okVerify, okTamper := 0, 0
		t0 := time.Now()
		for i := 0; i < N; i++ {
			A, B, y, err := ZkpNlKeygen(n)
			if err != nil { N = i + 1; break }
			proof, err := ZkpNlProve(A, B, y, n, zkpNlRounds, zkpMsg)
			if err != nil { N = i + 1; break }
			if ZkpNlVerify(B, y, n, zkpNlRounds, zkpMsg, proof) {
				okVerify++
			}
			// tamper: flip one bit in com_1[0]
			proof[0].Com1[0] ^= 1
			if !ZkpNlVerify(B, y, n, zkpNlRounds, zkpMsg, proof) {
				okTamper++
			}
			if timeExceeded(t0) { N = i + 1; break }
		}
		status := "PASS"
		if okVerify != N || okTamper != N { status = "FAIL" }
		fmt.Printf("    n=%2d  rounds=%d  verify=%d/%d  tamper_reject=%d/%d  [%s]\n",
			n, zkpNlRounds, okVerify, N, okTamper, N, status)
	}
	fmt.Println()
}

// ---------------------------------------------------------------------------
// Performance benchmarks [40]-[41]: ZKP
// ---------------------------------------------------------------------------

func benchZkpRnl() {
	const n = 256
	fmt.Printf("[42] ZKP-RNL sign+verify throughput  (n=%d)  [PQC-EXT]\n", n)
	mBase  := RnlMPoly(n)
	aRand  := RnlRandPoly(n, RnlQ)
	mBlind := RnlPolyAdd(mBase, aRand, RnlQ)
	s, C   := RnlKeygen(mBlind, n, RnlQ, RnlP)
	ops, elapsed := bench("", func() {
		w, c, z, err := RnlSigmaSign(s, mBlind, C, n, zkpMsg)
		if err == nil {
			RnlSigmaVerify(mBlind, C, n, zkpMsg, w, c, z)
		}
	})
	fmt.Printf("    n=%3d  sign+verify              : %s  (%d ops in %.2fs)\n",
		n, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	fmt.Println()
}

func benchZkpNl() {
	const (
		n      = 32
		rounds = 16
	)
	fmt.Printf("[43] ZKP-NL prove+verify throughput  (n=%d, rounds=%d)  [PQC-EXT]\n", n, rounds)
	A, B, y, _ := ZkpNlKeygen(n)
	ops, elapsed := bench("", func() {
		proof, err := ZkpNlProve(A, B, y, n, rounds, zkpMsg)
		if err == nil {
			ZkpNlVerify(B, y, n, rounds, zkpMsg, proof)
		}
	})
	fmt.Printf("    n=%2d  rounds=%d  prove+verify     : %s  (%d ops in %.2fs)\n",
		n, rounds, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	fmt.Println()
}

// benchQcMdpcKem is [54]: the deployed QC-MDPC KEM's cost, WITH A CONTROL
// (TODO #332).
//
// THE DEPLOYED POST-QUANTUM KEM HAD NO BENCHMARK ROW IN ANY OF THE SIX
// HARNESSES.  [41] benchmarks Stern-F, [40] HKEX-RNL at the ring #223 retired,
// and nothing measured the QC-MDPC KEM SECURITY.md recommends over the
// classical quartet -- not keygen, not encapsulation, not decapsulation.  The
// only published figures were hand-measured ones in CHANGELOG.md and
// MIGRATING.md, held to nothing.
//
// WHY IT CARRIES A CONTROL WHERE [32]-[43] DO NOT.  TODO #292's position is
// that a host-specific cost figure does not belong in CI, and this row prints
// in four REQUIRED jobs.  The grandfathered benchmarks print a rate nobody
// asserts on; this one earns its place by being a TEST as well as a figure, at
// no extra cost, because the operations it times are the ones it checks:
// decap(encap(pk)) must reproduce the encapsulated key, and decapsulating a
// uniform syndrome must yield a DIFFERENT one, so the implicit-rejection path
// of TODO #235 is reached rather than assumed.
//
// WHICH PATH THE FIGURE MEASURED IS PRINTED, because the two differ: TODO #330
// measured 1.99 ms against 3.46 ms for the decoder in C, the GJS channel its
// dudect Batch 10 registers.  An averaged "decap" rate would be a figure nobody
// could use.
//
// The decoder's outcome on the uniform syndrome is REPORTED, never asserted: a
// uniform r-bit syndrome is a decodable weight-t one with probability about
// C(2r,t)/2^r = 2^-11193, so asserting it fails to decode would be an assertion
// with a rate, and the key-differs check holds either way.
//
// SCOPE: THREE OF THE SIX HARNESSES, AND THE REASON DIFFERS BETWEEN THE TWO
// GROUPS, said rather than inferred from silence -- TODO #323 found this axis
// reading four of six harnesses with no sentence about the other two.
// herradura_tests.{s,asm,ino} carry no QC-MDPC at all, so there is nothing to
// time.  JAVA ships the KEM (SelfTest.java's [14]) and HAD NO BENCHMARK LAYER
// of any kind -- no timing helper, no rate formatter, no throughput row for any
// protocol -- so its gap was one LAYER wide where this one was one ROW wide, and
// Java's first benchmark was a decision about where benchmarks live in that port
// rather than a KEM question.  Filed as TODO #333 (#312) and CLOSED at v9.5.23:
// that row is [36] in src/java/herradurakex/Bench.java, in Java's own
// numbering, so this sentence is past tense because of it.
func benchQcMdpcKem() {
	fmt.Println("[54] HPKE-Stern-KEM keygen/encap/decap throughput  [CODE-BASED PQC]")
	fmt.Printf("    r=%d  d=%d  t=%d  (BIKE-128)\n", QcMdpcR, QcMdpcD, QcMdpcT)

	sup0, sup1, _, _, hPub := QcMdpcKeygen(nil)
	syn, c1, K := QcMdpcEncap(hPub, nil)
	c1r := NewRandBitArray(256).Bytes()

	// A uniform r-bit syndrome, drawn through the suite's own CSPRNG wrapper
	// so this adds no new spelling of "read the entropy source" to #316's draw
	// census.
	rb := make([]byte, 0, (QcMdpcR+7)/8+32)
	for len(rb) < (QcMdpcR+7)/8 {
		rb = append(rb, NewRandBitArray(256).Bytes()...)
	}
	rnd := new(big.Int).Mod(new(big.Int).SetBytes(rb[:(QcMdpcR+7)/8]),
		new(big.Int).Lsh(big.NewInt(1), uint(QcMdpcR)))

	row := func(label string, fn func()) {
		ops, elapsed := bench("", fn)
		fmt.Printf("    %-42s: %s  (%d ops in %.2fs)\n",
			label, fmtRate(ops, elapsed), ops, elapsed.Seconds())
	}
	row("keygen (incl. weak-key screen + inversion)", func() { QcMdpcKeygen(nil) })
	row("encap", func() { QcMdpcEncap(hPub, nil) })
	row("decap  SUCCESS path (decoder converges)",
		func() { QcMdpcDecapBgf(syn, c1, sup0, sup1) })
	row("decap  IMPLICIT-REJECTION path (TODO #235)",
		func() { QcMdpcDecapBgf(rnd, c1r, sup0, sup1) })

	// The control.  Fresh key, fresh ciphertext, both paths.
	okAgree := bytes.Equal(QcMdpcDecapBgf(syn, c1, sup0, sup1), K)
	okDiff := !bytes.Equal(QcMdpcDecapBgf(rnd, c1r, sup0, sup1), K)
	_, _, okDec := QcMdpcBgfDecode(rnd, sup0, sup1)

	// BIKE's transform (TODO #447): a sender who picks e itself -- weight t,
	// decodable, but not H(m) -- is rejected.  Its c0 DECODES, so the
	// H(m') = e' check and not the decoder is what rejects it, and the key it
	// gets is not K(m, c), the one it would have derived.
	pick, _ := QcMdpcPrfDraw(new(big.Int).SetBytes(NewRandBitArray(256).Bytes()), 2*QcMdpcR, QcMdpcT)
	f0, f1 := new(big.Int), new(big.Int)
	for _, j := range pick {
		if j < QcMdpcR {
			f0.SetBit(f0, j, 1)
		} else {
			f1.SetBit(f1, j-QcMdpcR, 1)
		}
	}
	g := new(big.Int).Xor(f0, QcMdpcMul(f1, hPub))
	mPick := NewRandBitArray(256).Bytes()
	lPick := QcMdpcFoL(f0, f1)
	c1p := make([]byte, QcMdpcMBytes)
	for i := range c1p {
		c1p[i] = mPick[i] ^ lPick[i]
	}
	okPickRej := !bytes.Equal(QcMdpcDecapBgf(g, c1p, sup0, sup1), QcMdpcFoK(mPick, g, c1p))
	_, _, okPickDec := QcMdpcBgfDecode(g, sup0, sup1)
	verdict := "FAIL"
	// ONE LINE ON PURPOSE, and do not let gofmt split it (TODO #333).  #318
	// fingerprints a test's PASS/FAIL-BEARING LINES, so with the assignment
	// on its own line the CONJUNCTION sits on a line carrying neither word
	// and the pin cannot see it: flipping `&&` to `||` here left every check
	// in spec/ green, demonstrated rather than argued.  C's [54] and
	// Python's both put the decision inside the printf that carries the
	// markers and so never had the hole -- 2 of 4, Go the outlier in the
	// same row #328 found it the outlier of.  Extracting a passFail() helper
	// is strictly worse: the words leave the body and the fingerprint
	// becomes "none", which is Go's own [52].
	if okAgree && okDiff && okPickDec && okPickRej { verdict = "PASS" }
	fmt.Printf("    control: encap/decap agree=%v  rejection key differs=%v  "+
		"uniform syndrome decoded=%v\n             sender-picked e decodes=%v  "+
		"and is rejected=%v  [%s]\n", okAgree, okDiff, okDec, okPickDec, okPickRej, verdict)
	fmt.Println()
}

// ---------------------------------------------------------------------------
// Security tests [23]-[25]: FPE / Tweakable / Accumulator (78.A/B/J)
// ---------------------------------------------------------------------------

func testFpeCorrectness() {
	fmt.Println("[23] FPE (78.A) encrypt→decrypt round-trip  [NEW]")
	N := testRounds(1000)
	ok := 0
	t0 := time.Now()
	for i := 0; i < N; i++ {
		P   := NewRandBitArray(256)
		key := NewRandBitArray(256).Bytes()
		ctx := NewRandBitArray(64).Bytes()
		C   := FpeEncrypt(P, key, ctx)
		D   := FpeDecrypt(C, key, ctx)
		if D.Equal(P) {
			ok++
		}
		if capPoll(i, N, 63, t0) {
			N = i + 1
			break
		}
	}
	status := "PASS"
	if ok != N { status = "FAIL" }
	fmt.Printf("    %d / %d round-trips correct  [%s]\n\n", ok, N, status)
}

func testTwkCorrectness() {
	fmt.Println("[24] Tweakable wide-block cipher (78.B) encrypt→decrypt round-trip  [NEW]")
	N := testRounds(1000)
	ok := 0
	t0 := time.Now()
	for i := 0; i < N; i++ {
		P      := NewRandBitArray(256)
		key    := NewRandBitArray(256).Bytes()
		sector := uint64(mrand.Int63())
		bidx   := uint32(mrand.Int31())
		C := TwkEncrypt(P, key, sector, bidx)
		D := TwkDecrypt(C, key, sector, bidx)
		if D.Equal(P) {
			ok++
		}
		if capPoll(i, N, 63, t0) {
			N = i + 1
			break
		}
	}
	status := "PASS"
	if ok != N { status = "FAIL" }
	fmt.Printf("    %d / %d round-trips correct  [%s]\n\n", ok, N, status)
}

func testAccumulatorCorrectness() {
	fmt.Println("[25] Cryptographic Accumulator (78.J) — Merkle proof  [NEW]")
	sizes  := []int{1, 2, 4, 8, 16}
	total, okValid, okReject := 0, 0, 0
	for _, n := range sizes {
		leaves := make([][]byte, n)
		for i := range leaves {
			leaves[i] = HaccumLeaf(NewRandBitArray(64).Bytes())
		}
		root := HaccumRoot(leaves)
		for idx := 0; idx < n; idx++ {
			proof := HaccumProve(leaves, idx)
			if HaccumVerify(root, leaves[idx], proof, idx) {
				okValid++
			}
			// tamper: flip a byte in the first sibling hash
			if len(proof) > 0 {
				tampered := make([][]byte, len(proof))
				for j, s := range proof {
					tampered[j] = append([]byte(nil), s...)
				}
				tampered[0][0] ^= 0xFF
				if !HaccumVerify(root, leaves[idx], tampered, idx) {
					okReject++
				}
			} else {
				okReject++ // leaf n=1 has empty proof — root == leaf, tamper not possible
			}
			total++
		}
	}
	status := "PASS"
	if okValid != total || okReject != total { status = "FAIL" }
	fmt.Printf("    valid=%d/%d  tamper_reject=%d/%d  [%s]\n\n",
		okValid, total, okReject, total, status)
}

// ---------------------------------------------------------------------------
// Security tests [26]-[27]: Masking / Ratchet (78.H/C)
// ---------------------------------------------------------------------------

func testMaskedHske() {
	fmt.Println("[26] Masked HSKE (78.H) — GF(2)-linearity masking  [NEW]")
	N := testRounds(200)
	okRt, okLin := 0, 0
	for i := 0; i < N; i++ {
		pt   := NewRandBitArray(256)
		key  := NewRandBitArray(256)
		ct, _  := HskeEncryptMasked(pt, key)
		rec, _ := HskeDecryptMasked(ct, key)
		if rec.Equal(pt) {
			okRt++
		}
	}
	// linearity: FscxRevolveMasked(A, B, r, n) == FscxRevolve(A, B, n)
	linN := 100
	for i := 0; i < linN; i++ {
		A := NewRandBitArray(256)
		B := NewRandBitArray(256)
		r := NewRandBitArray(256)
		direct := FscxRevolve(A, B, 64)
		masked := FscxRevolveMasked(A, B, r, 64)
		if masked.Equal(direct) {
			okLin++
		}
	}
	status := "PASS"
	if okRt != N || okLin != linN { status = "FAIL" }
	fmt.Printf("    round-trips=%d/%d  linearity=%d/%d  [%s]\n\n",
		okRt, N, okLin, linN, status)
}

func testRatchetForwardSecrecy() {
	fmt.Println("[27] Ratchet (78.C) — forward secrecy & key uniqueness  [NEW]")
	steps := testRounds(10); if steps > 10 { steps = 10 }
	okUniq, okDiv := true, true

	// key uniqueness: steps should produce distinct keys
	state := RatchetInit([]byte("test-seed-0"))
	var first []byte
	for i := 0; i < steps; i++ {
		var mk []byte
		state, mk = RatchetAdvance(state)
		if i == 0 {
			first = mk
		} else if bytes.Equal(mk, first) {
			okUniq = false
		}
	}

	// divergence: two seeds should not converge
	s1 := RatchetInit([]byte("seed-alice"))
	s2 := RatchetInit([]byte("seed-bob"))
	for i := 0; i < steps; i++ {
		var dummy []byte
		s1, dummy = RatchetAdvance(s1)
		s2, dummy = RatchetAdvance(s2)
		if s1.Equal(s2) { okDiv = false }
		_ = dummy
	}

	status := "PASS"
	if !okUniq || !okDiv { status = "FAIL" }
	uniqStr := "PASS"; if !okUniq { uniqStr = "FAIL" }
	divStr  := "PASS"; if !okDiv  { divStr  = "FAIL" }
	fmt.Printf("    key_uniqueness=%s  divergence=%s  [%s]\n\n",
		uniqStr, divStr, status)
}

func testHskeNlAead() {
	fmt.Println("[28] HSKE-NL-AEAD (TODO #95) — round-trip, tamper rejection, cross-language KAT  [NEW]")

	// Cross-language known-answer test (must match C/Go/Python suite outputs)
	kb := make([]byte, 32)
	nb := make([]byte, 32)
	for i := 0; i < 32; i++ {
		kb[i] = byte(i)
		nb[i] = byte(0xA0 ^ i)
	}
	katKey := NewBitArray(256, new(big.Int).SetBytes(kb))
	katNonce := NewBitArray(256, new(big.Int).SetBytes(nb))
	katPt := []byte("HSKE-NL-AEAD cross-language vector, 41 bytes!")
	katCt, katTag := HskeNlAeadEncrypt(katKey, katNonce, []byte("hdr"), katPt)
	okKat := fmt.Sprintf("%x", katCt) ==
		"d6f79a7caf75d073b25eb5107199f6fce5a29cd6428acc4537a2d2f3820ac4b6ee086d6b657734a37af5228e93" &&
		fmt.Sprintf("%x", katTag) ==
			"77f81d25cb1a4832a07a699839531025654fa30343aa85b7d17738efd2361839"
	// TODO #430: HSKE-NL-A3-AEAD under the same key and nonce, ad "hdr".
	kat3Ct, kat3Tag := HskeNla3AeadEncrypt(katKey, katNonce, []byte("hdr"),
		[]byte("HSKE-NL-A3-AEAD cross-language vector, 44 B!"))
	okKat3 := fmt.Sprintf("%x", kat3Ct) ==
		"d5853f791872b5fa4c01316041739c288a0c024f9059d099649da2342ab57020559f8248c7bd69a401d342dc" &&
		fmt.Sprintf("%x", kat3Tag) ==
			"d2b8b4dede6984b3003481a348143d2c1587e642cc25f79248dee1175af33af6"

	// Round-trip + tamper rejection over random inputs of irregular lengths
	trials := testRounds(50)
	if trials > 50 {
		trials = 50
	}
	okRt, okTamper := 0, 0
	okRt3, okTamper3, okCross := 0, 0, 0
	for t := 0; t < trials; t++ {
		key := NewRandBitArray(256)
		nonce := NewRandBitArray(256)
		pt := make([]byte, 1+(t*7)%97)
		ad := make([]byte, t%17)
		mrand.Read(pt)
		mrand.Read(ad)
		ct, tag := HskeNlAeadEncrypt(key, nonce, ad, pt)
		if rec, ok := HskeNlAeadDecrypt(key, nonce, ad, ct, tag); ok && bytes.Equal(rec, pt) {
			okRt++
		}
		badCt := append([]byte{ct[0] ^ 1}, ct[1:]...)
		badTag := append([]byte{tag[0] ^ 1}, tag[1:]...)
		badNonce := nonce.XorUint(1)
		badKey := key.XorUint(1)
		_, r1 := HskeNlAeadDecrypt(key, nonce, ad, badCt, tag)
		_, r2 := HskeNlAeadDecrypt(key, nonce, ad, ct, badTag)
		_, r3 := HskeNlAeadDecrypt(key, nonce, append(append([]byte{}, ad...), 'x'), ct, tag)
		_, r4 := HskeNlAeadDecrypt(key, badNonce, ad, ct, tag)
		_, r5 := HskeNlAeadDecrypt(badKey, nonce, ad, ct, tag)
		if !r1 && !r2 && !r3 && !r4 && !r5 {
			okTamper++
		}

		// TODO #430: the same five axes against HSKE-NL-A3-AEAD, on the same
		// (key, nonce, ad, pt); the round-trip is the accept-control.  Then
		// each scheme's artifact handed to the OTHER's decrypt: both are
		// format tag 2 on the wire, so only the tag keeps them apart.
		ct3, tag3 := HskeNla3AeadEncrypt(key, nonce, ad, pt)
		if rec, ok := HskeNla3AeadDecrypt(key, nonce, ad, ct3, tag3); ok && bytes.Equal(rec, pt) {
			okRt3++
		}
		badCt3 := append([]byte{ct3[0] ^ 1}, ct3[1:]...)
		badTag3 := append([]byte{tag3[0] ^ 1}, tag3[1:]...)
		_, q1 := HskeNla3AeadDecrypt(key, nonce, ad, badCt3, tag3)
		_, q2 := HskeNla3AeadDecrypt(key, nonce, ad, ct3, badTag3)
		_, q3 := HskeNla3AeadDecrypt(key, nonce, append(append([]byte{}, ad...), 'x'), ct3, tag3)
		_, q4 := HskeNla3AeadDecrypt(key, badNonce, ad, ct3, tag3)
		_, q5 := HskeNla3AeadDecrypt(badKey, nonce, ad, ct3, tag3)
		if !q1 && !q2 && !q3 && !q4 && !q5 {
			okTamper3++
		}
		_, x1 := HskeNla3AeadDecrypt(key, nonce, ad, ct, tag)
		_, x2 := HskeNlAeadDecrypt(key, nonce, ad, ct3, tag3)
		if !x1 && !x2 {
			okCross++
		}
	}
	status := "PASS"
	if !okKat || okRt != trials || okTamper != trials {
		status = "FAIL"
	}
	katStr := "PASS"
	if !okKat {
		katStr = "FAIL"
	}
	fmt.Printf("    kat=%s  roundtrip=%d/%d  tamper_reject=%d/%d  [%s]\n",
		katStr, okRt, trials, okTamper, trials, status)
	status3, kat3Str := "PASS", "PASS"
	if !okKat3 {
		kat3Str = "FAIL"
	}
	if !okKat3 || okRt3 != trials || okTamper3 != trials || okCross != trials {
		status3 = "FAIL"
	}
	fmt.Printf("    HSKE-NL-A3-AEAD (TODO #430): kat=%s  roundtrip=%d/%d  "+
		"tamper_reject=%d/%d  a1_a3_cross_reject=%d/%d  [%s]\n\n",
		kat3Str, okRt3, trials, okTamper3, trials, okCross, trials, status3)
}

func testHdrbg() {
	fmt.Println("[29] HDRBG (TODO #96) — KAT, determinism, reseed separation, block limit, monobit  [NEW]")

	// Cross-language KAT (must match C/Go/Python suite outputs)
	ent := make([]byte, 32)
	for i := range ent {
		ent[i] = byte(i)
	}
	d := DrbgSeed(ent, []byte("HDRBG-KAT"))
	out, _ := d.DrbgGenerate(80)
	okKat := fmt.Sprintf("%x", out) ==
		"3415ea7851088150aaf313cee57af5108080fbc51484c0923df9c39e53425e54"+
			"3ab48f56ee04d43c7e4004542858b1f7860dde85e300306186f82651fcfbda36"+
			"c5aac4a98998ae88d202edf9a6d02750"
	re := make([]byte, 16)
	for i := range re {
		re[i] = 0xa5
	}
	d.DrbgReseed(re)
	out2, _ := d.DrbgGenerate(32)
	okKat = okKat && fmt.Sprintf("%x", out2) ==
		"94a0a9e9b10adfb38f72383ab5658a15e535ae6879e11adb9bd476ef0af08072"

	// Determinism + personalization divergence + reseed separation
	d1 := DrbgSeed([]byte("ent-A"), []byte("p1"))
	d2 := DrbgSeed([]byte("ent-A"), []byte("p1"))
	d3 := DrbgSeed([]byte("ent-A"), []byte("p2"))
	s1, _ := d1.DrbgGenerate(64)
	s2, _ := d2.DrbgGenerate(64)
	s3, _ := d3.DrbgGenerate(64)
	okDet := bytes.Equal(s1, s2) && !bytes.Equal(s1, s3)
	d2.DrbgReseed([]byte("fresh"))
	s4, _ := d2.DrbgGenerate(64)
	s5, _ := d1.DrbgGenerate(64)
	okDet = okDet && !bytes.Equal(s4, s5)

	// Block-limit enforcement: 2 blocks requested with 1 remaining
	d4 := DrbgSeed([]byte("ent-limit"), nil)
	d4.Blocks = DrbgMaxBlocks - 1
	_, okOver := d4.DrbgGenerate(64)
	_, okLast := d4.DrbgGenerate(32)
	okLimit := !okOver && okLast

	// Monobit sanity on 8 KiB of output
	d5 := DrbgSeed([]byte("ent-monobit"), nil)
	stream, _ := d5.DrbgGenerate(8192)
	ones := 0
	for _, b := range stream {
		ones += bits.OnesCount8(b)
	}
	frac := float64(ones) / float64(8192*8)
	okMono := frac >= 0.48 && frac <= 0.52

	status := "PASS"
	if !okKat || !okDet || !okLimit || !okMono {
		status = "FAIL"
	}
	p := func(b bool) string {
		if b {
			return "PASS"
		}
		return "FAIL"
	}
	fmt.Printf("    kat=%s  determinism=%s  block_limit=%s  monobit=%.2f%%  [%s]\n\n",
		p(okKat), p(okDet), p(okLimit), frac*100, status)
}

func testWotsXmss() {
	const xmssH = 3 // 8 leaves; production uses h=10
	N := testRounds(3)
	okSign, okTamper, okReuse, okRangeReject := 0, 0, 0, 0
	fmt.Printf("[30] HPKS-WOTS-F / HPKS-XMSS-F sign+verify (h=%d)  [PQC]\n", xmssH)
	t0 := time.Now()
	for i := 0; i < N; i++ {
		seed := make([]byte, 32)
		for j := range seed { seed[j] = byte(mrand.Intn(256)) }
		kp   := HpksXmssKeygen(seed, xmssH)
		msg  := []byte("HPKS-XMSS-F security test")
		sig0, err0 := HpksXmssSign(msg, kp, 0)
		sig1, err1 := HpksXmssSign(msg, kp, 1)
		if err0 == nil && err1 == nil &&
			HpksXmssVerify(msg, sig0, kp.Root) && HpksXmssVerify(msg, sig1, kp.Root) {
			okSign++
		}
		if err0 == nil && !HpksXmssVerify([]byte("tampered"), sig0, kp.Root) {
			okTamper++
		}
		if err0 == nil && !HpksXmssVerify([]byte("different message"), sig0, kp.Root) {
			okReuse++
		}
		// TODO #262: an out-of-range leaf index (negative, or >= the tree
		// size) must be rejected by HpksXmssSign itself rather than
		// silently narrowed by uint32(leafIdx) into an in-range, already-
		// used leaf -- that would be WOTS key reuse.
		_, errNeg := HpksXmssSign(msg, kp, -1)
		_, errHigh := HpksXmssSign(msg, kp, len(kp.LeafHashes))
		if errNeg != nil && errHigh != nil {
			okRangeReject++
		}
		if timeExceeded(t0) { N = i + 1; break }
	}
	status := "PASS"
	if okSign != N || okTamper != N || okReuse != N || okRangeReject != N { status = "FAIL" }
	fmt.Printf("    sign_ok=%d/%d  tamper_reject=%d/%d  reuse_reject=%d/%d  range_reject=%d/%d  [%s]\n\n",
		okSign, N, okTamper, N, okReuse, N, okRangeReject, N, status)
}

func testHpkst() {
	const tN = 3
	N := testRounds(3)
	okSign, okTamper := 0, 0
	fmt.Printf("[31] HPKS-T  %d-of-%d threshold Schnorr over GF(2^n)*  [CLASSICAL]\n", tN, tN)
	t0 := time.Now()
	msg := []byte("HPKS-T threshold security test!")
	for i := 0; i < N; i++ {
		secrets := make([]*big.Int, tN)
		pubkeys := make([]*big.Int, tN)
		gGen    := big.NewInt(3)
		for j := 0; j < tN; j++ {
			kb := make([]byte, 32)
			for k := range kb { kb[k] = byte(mrand.Intn(256)) }
			secrets[j] = new(big.Int).SetBytes(kb)
			pubkeys[j] = GfPow(NewBitArray(256, gGen), NewBitArray(256, secrets[j])).BigInt()
		}
		cAgg, R, s := HpkstSign(secrets, pubkeys, msg)
		if HpkstVerify(cAgg, R, s, msg) {
			okSign++
		}
		sBad := new(big.Int).Xor(s, big.NewInt(1))
		if !HpkstVerify(cAgg, R, sBad, msg) {
			okTamper++
		}
		if timeExceeded(t0) { N = i + 1; break }
	}
	status := "PASS"
	if okSign != N || okTamper != N { status = "FAIL" }
	fmt.Printf("    sign_ok=%d/%d  tamper_reject=%d/%d  [%s]\n\n",
		okSign, N, okTamper, N, status)
}

// ---------------------------------------------------------------------------
// Failure aggregation (TODO #233)
//
// Until v3.0.8 this harness printed "[PASS]"/"[FAIL]" and exited 0 either way,
// so a failing security test could not fail its CI job: `native-go` was a
// required, blocking check that went green whenever a test failed -- it had no
// os.Exit call at all.  The same was true of the C and Python harnesses.
//
// The aggregate status is read off the printed output rather than threaded out
// of each of the ~141 fmt.Print* sites.  That is deliberate: this harness's
// contract *is* its output, the marker format is uniform, and swapping the
// file descriptor cannot be forgotten by whoever adds test [46] -- rewriting
// every call site to a checking helper can be, and would then regress the gate
// in silence, which is exactly the failure mode being fixed.
// ---------------------------------------------------------------------------

var (
	gFailures  int
	gFailLines []string
)

const gFailKeep = 32

// captureStdout redirects os.Stdout through a pipe, scanning every line that
// passes for a failure marker before relaying it to the real stdout.  The
// returned func restores os.Stdout and blocks until the relay has drained.
func captureStdout() func() {
	real := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		// Without a pipe there is no gate; say so rather than exiting 0 on a
		// silent downgrade.
		fmt.Fprintf(os.Stderr, "WARNING: stdout capture failed (%v); "+
			"[FAIL] markers will not be gated\n", err)
		return func() {}
	}
	os.Stdout = w
	done := make(chan struct{})
	go func() {
		defer close(done)
		br := bufio.NewReader(r)
		for {
			line, err := br.ReadString('\n')
			if line != "" {
				if strings.Contains(line, "[FAIL]") ||
					strings.Contains(line, "FAIL (accepted!)") {
					gFailures++
					if len(gFailLines) < gFailKeep {
						gFailLines = append(gFailLines,
							strings.TrimSpace(line))
					}
				}
				fmt.Fprint(real, line)
			}
			if err != nil {
				return
			}
		}
	}()
	return func() {
		os.Stdout = real
		w.Close()
		<-done
		r.Close()
	}
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	flagRounds := flag.Int("rounds", 0, "max iterations per security test (0 = test-specific default)")
	flagR      := flag.Int("r", 0, "alias for -rounds")
	flagTime   := flag.Float64("time", 0, "benchmark duration and per-test time cap in seconds (0 = defaults)")
	flagT      := flag.Float64("t", 0, "alias for -time")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr,
			"Usage: herradura_tests_go [-rounds N] [-time T]\n"+
				"  -rounds, -r N   max iterations per security test\n"+
				"  -time,   -t T   benchmark duration and per-test time cap (seconds)\n"+
				"  Env: HTEST_ROUNDS=N  HTEST_TIME=T\n")
	}
	flag.Parse()

	if envR := os.Getenv("HTEST_ROUNDS"); envR != "" {
		if v, err := strconv.Atoi(envR); err == nil && v > 0 && *flagRounds == 0 && *flagR == 0 {
			gRounds = v
		}
	}
	if envT := os.Getenv("HTEST_TIME"); envT != "" {
		if v, err := strconv.ParseFloat(envT, 64); err == nil && v > 0 && *flagTime == 0 && *flagT == 0 {
			gBenchDur  = time.Duration(v * float64(time.Second))
			gTimeLimit = gBenchDur
		}
	}
	if r := *flagRounds; r > 0 { gRounds = r }
	if r := *flagR;      r > 0 { gRounds = r }
	if t := *flagTime;   t > 0 {
		gBenchDur  = time.Duration(t * float64(time.Second))
		gTimeLimit = gBenchDur
	}
	if t := *flagT; t > 0 {
		gBenchDur  = time.Duration(t * float64(time.Second))
		gTimeLimit = gBenchDur
	}
	if gBenchDur == 0 { gBenchDur = time.Second }

	restore := captureStdout()

	fmt.Println("=== Herradura KEx — Security & Performance Tests (Go) ===")
	if gRounds > 0 || gTimeLimit > 0 {
		switch {
		case gRounds > 0 && gTimeLimit > 0:
			fmt.Printf("    Config: rounds=%d  time_limit=%.2fs\n", gRounds, gTimeLimit.Seconds())
		case gRounds > 0:
			fmt.Printf("    Config: rounds=%d\n", gRounds)
		default:
			fmt.Printf("    Config: time_limit=%.2fs\n", gTimeLimit.Seconds())
		}
	}
	fmt.Println()

	fmt.Println("--- Security Tests: Classical Protocols ---\n")
	testHkexGFCorrectness()
	testAvalanche()
	testOrbitPeriod()
	testBitFrequency()
	testHkexGFKeySensitivity()
	testHkexGFEveResistance()
	testHpksSchnorrCorrectness()
	testHpksSchnorrEveResistance()
	testHpkeRoundTrip()

	fmt.Println("--- Security Tests: PQC Extension (NL-FSCX + HKEX-RNL) ---\n")
	testNlFscxV1Nonlinearity()
	testNlFscxV2BijectiveInverse()
	testHskeNlA1Correctness()
	testHskeNlA2Correctness()
	testHkexRnlCorrectness()
	testHpksNlCorrectness()
	testHpkeNlCorrectness()

	fmt.Println("--- Security Tests: Code-Based PQC (Stern-F) ---\n")
	testHpksSternFCorrectness()
	testHpkeSternFCorrectness()

	fmt.Println("--- Security Tests: Hash (HFSCX-256) ---\n")
	testHfscx256KAV()

	fmt.Println("--- Security Tests: Code-Based PQC (Ring Signatures) ---\n")
	testHpksSternRingCorrectness()

	fmt.Println("--- Security Tests: ZKP (Ring-LWR Sigma + NL-FSCX ZKBoo) ---\n")
	testZkpRnlCorrectness()
	testZkpNlCorrectness()

	fmt.Println("--- Security Tests: FPE / Tweakable / Accumulator (78.A/B/J) ---\n")
	testFpeCorrectness()
	testTwkCorrectness()
	testAccumulatorCorrectness()

	fmt.Println("--- Security Tests: Masking / Ratchet (78.H/C) ---\n")
	testMaskedHske()
	testRatchetForwardSecrecy()
	testHskeNlAead()
	testHdrbg()
	testWotsXmss()
	testHpkst()

	fmt.Println("--- Performance Benchmarks ---\n")
	benchFscx()
	benchHkexGFPow()
	benchHkexHandshake()
	benchHskeRoundTrip()
	benchHpkeRoundTrip()
	benchNlFscxRevolve()
	benchHskeNlA1RoundTrip()
	benchHskeNlA2RoundTrip()
	benchHkexRnlHandshake()
	benchHpksSternF()
	benchZkpRnl()
	benchZkpNl()
	benchQcMdpcKem()
	testHcred()
	testWeakKeyRejection()
	testFpeTwkDomainSeparation()
	testNlFscxV3()
	testNlFscxV3Consumers()
	testRnlMBlindGuard()
	testHcredKkw()
	testQcmdpcWeakKeyScreen()
	testQcprfSeedExpansion()
	testSternWitnessBinding()
	testRnlKem()
	testHskeOtp()

	// Failure gate (TODO #233).  Exit non-zero if any check reported [FAIL],
	// so that `native-go` can actually fail.  There is no allow-list: the C
	// harness's banner used to describe [4] "Bit-frequency bias" as an
	// "expected FAIL", but [4] passes in all three languages (FSCX(A,B) over
	// random A is bit-balanced; what is not PRF-like about FSCX is its
	// 3-bits-per-flip diffusion, which is test [2]'s job).  That banner line
	// has been corrected rather than encoded here as an exemption.
	restore()
	if gFailures > 0 {
		fmt.Printf("\n*** FAILED: %d check(s) reported [FAIL] ***\n", gFailures)
		for _, line := range gFailLines {
			fmt.Printf("    %s\n", line)
		}
		if gFailures > len(gFailLines) {
			fmt.Printf("    ... and %d more\n", gFailures-len(gFailLines))
		}
		os.Exit(1)
	}
	fmt.Println("\n*** OK: no check reported [FAIL] ***")
}

// Security test [44]: HCRED hybrid credential.  Appended after the benchmarks
// to avoid renumbering [32]-[43] across all three languages (TODO #128
// Batch 4); same number and checks in C, Go, and Python.
func testHcred() {
	fmt.Println("[44] HCRED hybrid credential: completeness + tamper/replay rejection  [PQC-EXT]")
	n := 32
	N := testRounds(3)
	R := 4
	okVerify, okReplay, okSynd, okKey, okSplit, okCred := 0, 0, 0, 0, 0, 0
	t0 := time.Now()
	mBase := RnlMPoly(n)
	for i := 0; i < N; i++ {
		aRand := RnlRandPoly(n, RnlQ)
		mB := RnlPolyAdd(mBase, aRand, RnlQ)
		seedH := NewRandBitArray(n)
		s, C, e := HcredUserKeygen(mB, n)
		y := HcredSyndrome(seedH, e, n)
		proof, err := HcredProve(s, mB, C, seedH, y, n, R, zkpMsg)
		if err != nil {
			N = i + 1
			break
		}
		if HcredVerify(mB, C, seedH, y, proof, n, R, zkpMsg) {
			okVerify++
		}
		if !HcredVerify(mB, C, seedH, y, proof, n, R, zkpMsg2) {
			okReplay++
		}
		yBad := new(big.Int).Xor(y, big.NewInt(1))
		if !HcredVerify(mB, C, seedH, yBad, proof, n, R, zkpMsg) {
			okSynd++
		}
		s2, C2, _ := HcredUserKeygen(mB, n)
		_ = s2
		if !HcredVerify(mB, C2, seedH, y, proof, n, R, zkpMsg) {
			okKey++
		}
		// Split witness: s2 satisfies C2 but not this y — prove must refuse.
		if _, err2 := HcredProve(s2, mB, C2, seedH, y, n, R, zkpMsg); err2 != nil {
			okSplit++
		}
		// Issuer binding round-trip (Stern-F signature over (m,C,seed_H,y)).
		isd, ie, isyn := SternFKeygen(n)
		cred := HcredIssue(mB, C, seedH, y, n, ie, isd, 8)
		if HcredCredVerify(mB, C, seedH, y, n, cred, isd, isyn) {
			okCred++
		}
		if timeExceeded(t0) {
			N = i + 1
			break
		}
	}
	status := "PASS"
	if okVerify != N || okReplay != N || okSynd != N || okKey != N ||
		okSplit != N || okCred != N {
		status = "FAIL"
	}
	fmt.Printf("    n=%d R=%d  verify=%d/%d  replay_reject=%d/%d"+
		"  synd_reject=%d/%d  key_reject=%d/%d  split_refuse=%d/%d"+
		"  cred=%d/%d  [%s]\n",
		n, R, okVerify, N, okReplay, N, okSynd, N, okKey, N,
		okSplit, N, okCred, N, status)
	fmt.Println()
}

// Security test [45]: weak-key & malformed-input rejection.  Appended
// after [44] to avoid renumbering (same number in C/Go/Python; TODO #131).
// Exercises the guarded protocol-level API (GfPubIsValid/HkexGfAgree/
// HpksVerify/HpkeEncrypt/HpkeDecrypt) added to src/go/herradura/herradura.go by
// TODO #144, rather than local test-only duplicates.
// [46] fpe/twk domain separation (TODO #242). The two primitives shared an
// unseparated HFSCX-256(key || tweak) subkey derivation until v4.0.0, so a
// 12-byte fpe context equal to twk's sector_be64 || bidx_be32 made them the
// identical function. Regression guard: they must differ on exactly that input,
// and the key/tweak boundary must be length-encoded.
func testFpeTwkDomainSeparation() {
	fmt.Println("[46] fpe/twk domain separation + no cross-primitive collision  [SECURITY]")
	N := testRounds(200)
	coll, amb := 0, 0
	t0 := time.Now()
	for i := 0; i < N; i++ {
		P := NewRandBitArray(256)
		key := NewRandBitArray(256).Bytes()
		sector := binary.BigEndian.Uint64(NewRandBitArray(64).Bytes())
		bidx := binary.BigEndian.Uint32(NewRandBitArray(32).Bytes())
		ctx := make([]byte, 12)
		binary.BigEndian.PutUint64(ctx, sector)
		binary.BigEndian.PutUint32(ctx[8:], bidx)
		if FpeEncrypt(P, key, ctx).Equal(TwkEncrypt(P, key, sector, bidx)) {
			coll++
		}
		if FpeEncrypt(P, key[:2], key[2:3]).Equal(FpeEncrypt(P, key[:1], key[1:3])) {
			amb++
		}
		if capPoll(i, N, 63, t0) {
			N = i + 1
			break
		}
	}
	status := "PASS"
	if coll != 0 || amb != 0 {
		status = "FAIL"
	}
	fmt.Printf("    n=%d  fpe/twk collisions=%d  key-boundary collisions=%d  [%s]\n\n",
		N, coll, amb, status)
}

// [47] NL-FSCX v3 primitive (TODO #255). Four properties, each of which the
// design rests on and none of which is implied by the others:
//
//	(a) the chi layer matches a straightforward per-row reference;
//	(b) chi^-1 . chi == id, and the revolve round-trips at R3Value -- chi
//	    being a bijection on ODD rows is what makes the layer invertible;
//	(c) the row partition is legal: every row odd and >= 5, summing to the
//	    key width.  A 3-row would be a complete break (§11.33.4), so this is
//	    a security assertion, not a bookkeeping one;
//	(d) v3 differs from v2 at the same round count -- a guard against a chi
//	    layer that silently degenerates to the identity.
func testNlFscxV3() {
	fmt.Println("[47] NL-FSCX v3: chi vs reference, invertibility, partition  [SECURITY]")
	N := testRounds(200)
	rows := V3Rows(256)
	rowsum, badrow := 0, 0
	for _, L := range rows {
		if L < 5 || L%2 == 0 {
			badrow++
		}
		rowsum += L
	}
	badRef, badInv, badRT, sameAsV2 := 0, 0, 0, 0
	t0 := time.Now()
	for i := 0; i < N; i++ {
		P := NewRandBitArray(256)
		K := NewRandBitArray(256)
		// (a) chi against a per-row reference
		C := NlChiV3(P)
		ref := NewZero(256)
		off := 0
		for _, L := range rows {
			for j := 0; j < L; j++ {
				bi := P.Bit(off + j)
				b1 := P.Bit(off + (j+1)%L)
				b2 := P.Bit(off + (j+2)%L)
				ref.SetBit(off+j, bi^((1-b1)&b2))
			}
			off += L
		}
		if !ref.Equal(C) {
			badRef++
		}
		// (b) invertibility
		if !NlChiV3Inv(C).Equal(P) {
			badInv++
		}
		Y := NlFscxRevolveV3(P, K, R3Value)
		if !NlFscxRevolveV3Inv(Y, K, R3Value).Equal(P) {
			badRT++
		}
		// (d) v3 != v2
		if NlFscxRevolveV2(P, K, R3Value).Equal(Y) {
			sameAsV2++
		}
		if capPoll(i, N, 63, t0) {
			N = i + 1
			break
		}
	}
	status := "PASS"
	if rowsum != 256 || badrow != 0 || badRef != 0 || badInv != 0 || badRT != 0 || sameAsV2 != 0 {
		status = "FAIL"
	}
	fmt.Printf("    n=%d  R3Value=%d  rows=%d sum=%d illegal=%d  chi!=ref=%d"+
		"  chi-inv fails=%d  revolve round-trip fails=%d  v3==v2=%d  [%s]\n\n",
		N, R3Value, len(rows), rowsum, badrow, badRef, badInv, badRT, sameAsV2, status)
}

// [48] The NL-FSCX v3 consumers (TODO #255).  [47] pins the primitive; this
// pins the five constructions on top of it, and every check is a property the
// primitive alone does not give you:
//
//	(a) each consumer round-trips.  A wrong round count still round-trips;
//	    a wrong INVERSE round count does not;
//	(b) each v3 consumer differs from its v2 counterpart on the same inputs
//	    -- the domain-separation assertion.  A copy-paste that reused v2's
//	    DS strings or tags would still round-trip;
//	(c) fpe --v3 and twk --v3 disagree at a 12-BYTE CONTEXT, the exact shape
//	    of the TODO #241 bug (§11.24.4) where the v2 pair were literally the
//	    same function whenever ctx == sector||bidx.  [46] guards the v2 pair;
//	(d) the duplex rejects a flipped AD.
func testNlFscxV3Consumers() {
	fmt.Println("[48] NL-FSCX v3 consumers: round-trip, v2 separation, AEAD  [SECURITY]")
	N := testRounds(100)
	const sector uint64 = 0x0123456789ABCDEF
	const bidx uint32 = 0x00C0FFEE
	tw12 := make([]byte, 12)
	binary.BigEndian.PutUint64(tw12, sector)
	binary.BigEndian.PutUint32(tw12[8:], bidx)

	badRT, sameAsV2, fpeEqTwk, forged := 0, 0, 0, 0
	t0 := time.Now()
	for i := 0; i < N; i++ {
		P := NewRandBitArray(256)
		K := NewRandBitArray(256)
		nonce := NewRandBitArray(256)
		pt := make([]byte, 40)
		for j := range pt {
			pt[j] = P.Bytes()[j%32] ^ byte(j)
		}

		// hske-nla3
		E3 := NlFscxRevolveV3(P, K, R3Value)
		if !NlFscxRevolveV3Inv(E3, K, R3Value).Equal(P) {
			badRT++
		}
		if NlFscxRevolveV2(P, K, 3*256/4).Equal(E3) {
			sameAsV2++
		}

		// hske-duplex3
		ct, tag := HskeNlV3DuplexEncrypt(K, nonce, []byte("ad"), pt)
		if got, ok := HskeNlV3DuplexDecrypt(K, nonce, []byte("ad"), ct, tag); !ok ||
			!bytes.Equal(got, pt) {
			badRT++
		}
		if _, ok := HskeNlV3DuplexDecrypt(K, nonce, []byte("AD"), ct, tag); ok {
			forged++
		}
		ct2, _ := HskeNlV2DuplexEncrypt(K, nonce, []byte("ad"), pt)
		if bytes.Equal(ct2, ct) {
			sameAsV2++
		}

		// fpe --v3 / twk --v3, and the 12-byte-context collision (c)
		keyB := K.Bytes()
		F3 := FpeV3Encrypt(P, keyB, tw12)
		if !FpeV3Decrypt(F3, keyB, tw12).Equal(P) {
			badRT++
		}
		if FpeEncrypt(P, keyB, tw12).Equal(F3) {
			sameAsV2++
		}
		T3 := TwkV3Encrypt(P, keyB, sector, bidx)
		if !TwkV3Decrypt(T3, keyB, sector, bidx).Equal(P) {
			badRT++
		}
		if TwkEncrypt(P, keyB, sector, bidx).Equal(T3) {
			sameAsV2++
		}
		if F3.Equal(T3) {
			fpeEqTwk++
		}

		if capPoll(i, N, 63, t0) {
			N = i + 1
			break
		}
	}
	status := "PASS"
	if badRT != 0 || sameAsV2 != 0 || fpeEqTwk != 0 || forged != 0 {
		status = "FAIL"
	}
	fmt.Printf("    n=%d  round-trip fails=%d  v3==v2=%d  fpe-v3==twk-v3 at "+
		"12-byte ctx=%d  AEAD forgeries=%d  [%s]\n\n",
		N, badRT, sameAsV2, fpeEqTwk, forged, status)
}

// [49] The HKEX-RNL peer-m_blind substitution guard (TODO #261).  m_blind is
// chosen by the INITIATOR and its uniformity rests entirely on that party's RNG
// (TODO #89), so the responder cannot verify the draw -- it can only reject the
// degenerate shapes that break the construction outright: a sparse m_blind makes
// C = round_p(m_blind*s) leak s almost directly, and a clustered one collapses
// the rounding noise the hardness argument depends on.  Untested in all four
// languages until TODO #261.  (a) is the accept-control: a guard that rejects
// everything would otherwise score a perfect pass on (b)-(e).
func testRnlMBlindGuard() {
	fmt.Println("[49] HKEX-RNL peer-m_blind substitution guard  [SECURITY]")
	const n = 256
	N := testRounds(50)
	badAccept, badReject, nRun := 0, 0, 0
	for i := 0; i < N; i++ {
		nRun++
		// (a) accept-control: a genuine uniform draw must pass.
		uniform := RnlRandPoly(n, RnlQ)
		if !RnlValidateMBlind(uniform, RnlQ) {
			badReject++
		}
		// (f) TODO #371: RnlValidatePub, the same two tests over Z_p for a
		//     peer's public value C.  Accept-control: (a)'s draw reduced mod p
		//     (no new draw); then all-zero, sparse at full range, clustered at
		//     full count, and both sides of the count boundary.
		pub := make([]int, n)
		for j, c := range uniform {
			pub[j] = c % RnlP
		}
		if !RnlValidatePub(pub) {
			badReject++
		}
		if RnlValidatePub(make([]int, n)) {
			badAccept++
		}
		pSparse := make([]int, n)
		for j := 0; j < n/8; j++ {
			pSparse[j] = RnlP - 1
		}
		if RnlValidatePub(pSparse) {
			badAccept++
		}
		pClustered := make([]int, n)
		for j := range pClustered {
			pClustered[j] = 1 + j%(RnlP/8-1)
		}
		if RnlValidatePub(pClustered) {
			badAccept++
		}
		pEdge := make([]int, n)
		for j := 0; j < n/4; j++ {
			pEdge[j] = RnlP - 1
		}
		if !RnlValidatePub(pEdge) {
			badReject++
		}
		pEdge[n/4-1] = 0
		if RnlValidatePub(pEdge) {
			badAccept++
		}
		// (b) the all-zero polynomial.
		if RnlValidateMBlind(make([]int, n), RnlQ) {
			badAccept++
		}
		// (c) sparse: n/8 non-zero, full range -- isolates the count bound.
		sparse := make([]int, n)
		for j := 0; j < n/8; j++ {
			sparse[j] = RnlQ - 1
		}
		if RnlValidateMBlind(sparse, RnlQ) {
			badAccept++
		}
		// (d) clustered: all non-zero but inside [1, q/8) -- isolates the
		//     range bound.
		clustered := make([]int, n)
		for j := range clustered {
			clustered[j] = 1 + mrand.Intn(RnlQ/8-1)
		}
		if RnlValidateMBlind(clustered, RnlQ) {
			badAccept++
		}
		// (e) the count boundary, both sides.  Range is full in both, so only
		//     the non-zero count decides.
		for _, tc := range []struct {
			nz   int
			want bool
		}{{n / 4, true}, {n/4 - 1, false}} {
			poly := make([]int, n)
			for j := 0; j < tc.nz; j++ {
				poly[j] = RnlQ - 1
			}
			if got := RnlValidateMBlind(poly, RnlQ); got != tc.want {
				if got {
					badAccept++
				} else {
					badReject++
				}
			}
		}
	}
	ok := badAccept == 0 && badReject == 0
	verdict := "PASS"
	if !ok {
		verdict = "FAIL"
	}
	fmt.Printf("    n=%d  bad accepts=%d  bad rejects=%d  [%s]\n\n",
		nRun, badAccept, badReject, verdict)
}

// [50] HCRED-KKW prove/verify and its rejection axes (TODO #266).
//
// KKW shipped in all four languages under TODO #261 verified only
// STRUCTURALLY -- round-trips plus rejection checks written by hand during each
// port and then thrown away.  Three of the four ports carried a real
// transcription bug found that way, THIS ONE INCLUDED: the "reveal aux when
// party N-1 is opened" condition was inverted here on the first pass, and every
// genuine proof failed verification until a fail-point-tagged debug run
// isolated it.  Nothing kept that check.  KAT/hcred_kkw.json now pins the
// VERIFY side across all four languages; this is the PROVE side, which a
// consume-only vector cannot reach by construction.
//
// (a) is the accept-control: without it a verifier that refused everything
// would score a perfect 6/6 on the rejection axes below.
func testHcredKkw() {
	fmt.Println("[50] HCRED-KKW prove/verify + rejection axes  [PQC-EXT]")
	const n = 32
	const nPar, m, tau = 4, 4, 2 // demo params; production is (64, 343, 27)
	N := testRounds(1)
	msg := []byte("HCRED-KKW test [50]")
	nRun, okVerify := 0, 0
	names := []string{"wrong_msg", "flip_W", "flip_u", "flip_t",
		"flip_pre_root", "relabel_pbar"}
	rejected := map[string]int{}

	t0 := time.Now()
	for i := 0; i < N; i++ {
		nRun++
		mB := RnlPolyAdd(RnlMPoly(n), RnlRandPoly(n, RnlQ), RnlQ)
		seedH := NewRandBitArray(n)
		s, c, eInt := HcredUserKeygen(mB, n)
		y := HcredSyndrome(seedH, eInt, n)
		p, err := HcredProveKkw(s, mB, c, seedH, y, n, nPar, m, tau, msg)
		if err != nil {
			fmt.Printf("    prove error: %v  [FAIL]\n\n", err)
			return
		}
		// (a) accept-control.
		if HcredVerifyKkw(mB, c, seedH, y, p, n, msg) {
			okVerify++
		}
		// (b)-(g) the six axes, the same set KAT/hcred_kkw.json's tamper table
		// applies -- so a divergence between this and the vector is itself
		// visible rather than two independent opinions about what to check.
		e0, r0 := -1, -1
		for k := range p.Online {
			if e0 < 0 || k < e0 {
				e0 = k
			}
		}
		for k := range p.Pre {
			if r0 < 0 || k < r0 {
				r0 = k
			}
		}
		// MESSAGE BINDING.  THREE independent bindings, not the one term a
		// reader models: the opened SUBSET, the rho PROJECTION (drawn from a
		// hash over stmt, so a tampered message moves it and the residual
		// check fails at 1 - 1/q per opened emulation) and the pbar
		// challenge.  ~2e-12 at this triple (TODO #322).
		if !HcredVerifyKkw(mB, c, seedH, y, p, n, append(append([]byte{}, msg...), '!')) {
			rejected["wrong_msg"]++
		}
		// Each case rebuilds from the same proof and restores after, so a
		// mutation never leaks into the next axis.
		origW := p.W
		p.W++
		if !HcredVerifyKkw(mB, c, seedH, y, p, n, msg) {
			rejected["flip_W"]++
		}
		p.W = origW

		origU := p.Online[e0].U
		p.Online[e0].U = (origU + 1) % RnlQ
		if !HcredVerifyKkw(mB, c, seedH, y, p, n, msg) {
			rejected["flip_u"]++
		}
		p.Online[e0].U = origU

		origT := p.Online[e0].T[0]
		p.Online[e0].T[0] = (origT + 1) % RnlQ
		if !HcredVerifyKkw(mB, c, seedH, y, p, n, msg) {
			rejected["flip_t"]++
		}
		p.Online[e0].T[0] = origT

		p.Pre[r0][0] ^= 1
		if !HcredVerifyKkw(mB, c, seedH, y, p, n, msg) {
			rejected["flip_pre_root"]++
		}
		p.Pre[r0][0] ^= 1

		origPbar := p.Online[e0].Pbar
		p.Online[e0].Pbar = (origPbar + 1) % nPar
		if !HcredVerifyKkw(mB, c, seedH, y, p, n, msg) {
			rejected["relabel_pbar"]++
		}
		p.Online[e0].Pbar = origPbar
		// One proof costs seconds, so poll every iteration (mask 0); the
		// scoring below runs on nRun.  Python's port always had this cap; C
		// and Go had none, so -r 20 ran 20 full proofs (TODO #340).
		if capPoll(i, N, 0, t0) {
			break
		}
	}

	ok := nRun > 0 && okVerify == nRun
	miss := ""
	for _, k := range names {
		if rejected[k] != nRun {
			ok = false
			if miss != "" {
				miss += ","
			}
			miss += k
		}
	}
	if miss == "" {
		miss = "none"
	}
	verdict := "PASS"
	if !ok {
		verdict = "FAIL"
	}
	fmt.Printf("    n=%d  verified=%d/%d  rejections missed=%s  "+
		"(N=%d, M=%d, tau=%d)  [%s]\n\n",
		nRun, okVerify, nRun, miss, nPar, m, tau, verdict)
}

// [51] The QC-MDPC weak-key screen (TODO #261).  QcMdpcKeyIsStrong rejects and
// redraws any private polynomial whose cyclic distance spectrum has a
// multiplicity above 5 -- the screen TODO #235 Part 1 added to make the entire
// measured DFR tail unreachable from keygen.  Until TODO #261 it was UNTESTED IN
// ALL FOUR LANGUAGES: it is called only from QcMdpcKeygen, so nothing in
// tests/suite/, SelfTest.java or tests/cli/ ever exercised it, and a screen
// that accepted everything would have passed the entire repo -- the same
// four-way absence #261 found for RnlValidateMBlind before it became test [49].
//
// SCOPE: the screen covers KEYGEN only.  No PEM decode path checks an imported
// key's spectrum, in any language, and that is a recorded position rather than
// an oversight -- a supplied arithmetic-progression key fails its own
// decapsulations, a self-inflicted denial of service and not a confidentiality
// break (SecurityProofsCode/qcmdpc_dfr_weak_keys.py section 4).
//
// The supports are PINNED, not sampled, so each case asserts a known answer
// rather than a probable one, and every one is exactly QcMdpcD = 15 elements
// because C's qcmdpc_key_is_strong takes a QcMdpcPriv whose support arrays are
// fixed at that width.  qcSupWrap is the interesting one: its run of
// consecutive positions straddles zero (12318..12322, 0..2), so its true
// multiplicity is QcMdpcMaxMult+1 and it must be rejected -- but computed
// WITHOUT the min(d, r-d) cyclic fold the run splits in two and the largest
// count is QcMdpcMaxMult, so it would be accepted.  An implementation that
// dropped the fold passes every other case and fails only that one.
//
// RE-DERIVED at BIKE-128's r = 12323, d = 71 by TODO #276.  The previous set
// was 15 elements over r = 523 with an accept-control on a bound of 5; the
// names no longer carry the number (qcSupBound/B6 became qcSupBound/qcSupOver) so
// that the next parameter move cannot leave them lying.  A run of L consecutive
// positions gives cyclic distance 1 a multiplicity of L-1, which is how the two
// boundary cases are built.
var (
	qcSupAP1 = []int{
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
		20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36,
		37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53,
		54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70,
	}
	qcSupAP35 = []int{
		0, 35, 70, 105, 140, 175, 210, 245, 280, 315, 350, 385, 420, 455, 490,
		525, 560, 595, 630, 665, 700, 735, 770, 805, 840, 875, 910, 945, 980,
		1015, 1050, 1085, 1120, 1155, 1190, 1225, 1260, 1295, 1330, 1365,
		1400, 1435, 1470, 1505, 1540, 1575, 1610, 1645, 1680, 1715, 1750,
		1785, 1820, 1855, 1890, 1925, 1960, 1995, 2030, 2065, 2100, 2135,
		2170, 2205, 2240, 2275, 2310, 2345, 2380, 2415, 2450,
	}
	// max multiplicity exactly QcMdpcMaxMult -- accepted, the boundary from below
	qcSupBound = []int{
		0, 1, 2, 3, 4, 5, 6, 146, 158, 514, 534, 631, 652, 791, 1387, 1404,
		1645, 1931, 2060, 2180, 2352, 2468, 2549, 2714, 2986, 3365, 3493,
		3729, 3991, 4338, 4459, 4475, 4850, 5182, 5188, 5197, 5233, 5652,
		5779, 5952, 6182, 6365, 6374, 6407, 6471, 6475, 6689, 7099, 7276,
		7666, 7759, 7844, 7980, 8674, 8770, 9162, 9385, 9781, 9835, 10487,
		10523, 10552, 10743, 10880, 10902, 11159, 11175, 11292, 11309, 11518,
		12108,
	}
	// the run is {0..7} instead: multiplicity QcMdpcMaxMult+1, one element over
	qcSupOver = []int{
		0, 1, 2, 3, 4, 5, 6, 7, 40, 565, 1173, 1208, 1337, 1537, 1895, 2017,
		2588, 2958, 2964, 3057, 3159, 3251, 3514, 3562, 4086, 4143, 4705,
		4727, 4989, 5010, 5023, 5088, 5200, 5310, 6069, 6161, 6505, 6553,
		6806, 7189, 7203, 7393, 7464, 7609, 7936, 8006, 8022, 8109, 8278,
		8325, 8387, 8630, 8780, 8894, 9077, 9805, 10206, 10252, 10591, 10597,
		10717, 10983, 10988, 11178, 11225, 11417, 11692, 11747, 12066, 12270,
		12313,
	}
	// cyclic multiplicity QcMdpcMaxMult+1, non-cyclic QcMdpcMaxMult -- the fold discriminator
	qcSupWrap = []int{
		0, 1, 2, 170, 330, 362, 800, 910, 1035, 1379, 1404, 1720, 1968, 2088,
		2493, 2587, 2677, 3186, 3193, 3213, 3578, 3656, 3720, 3907, 3979,
		3986, 4033, 4047, 4363, 4424, 4462, 4517, 4639, 5289, 5561, 5691,
		5804, 5839, 5857, 5978, 6267, 6608, 6821, 6834, 7023, 8356, 8358,
		8415, 8618, 8883, 8898, 8920, 8946, 9352, 9603, 9721, 9727, 9739,
		10135, 10467, 10629, 10880, 11490, 11834, 11879, 12182, 12318, 12319,
		12320, 12321, 12322,
	}
)

// ---------------------------------------------------------------------------
// [53] The two properties no Stern test asserted (TODO #298).
//
// Every other check on Stern-F and Stern-Ring here asserts COMPLETENESS (an
// honest transcript verifies) or SOUNDNESS-BY-TAMPER (a poked one does not),
// and neither can see either defect below.
//
// (a) WITNESS-WEIGHT BINDING.  The b = 0 response must bind wt(e) = t.  Until
//     v8.0.0 the prover drew r weight-t and the verifier checked wt(sigma(r))
//     for b = 0 and wt(r) for b = 1 -- both the prover's own BLINDING value --
//     so nothing bound wt(e), and the statement proved was only "I know some
//     preimage of s under H".  H is n/2 x n, so a preimage is one Gaussian
//     elimination away from the PUBLIC key: universal forgery, no secret.  The
//     honest signature is checked FIRST as an accept control, or a verifier
//     that rejected everything would score the forgery case perfectly.
//
// (b) COMMITMENT DISTINCTNESS.  No commitment value may repeat across the
//     member-rounds of one ring signature -- TODO #297's constant b = 0 dummy
//     c0 stated as an invariant, so it is catchable in ONE port rather than by
//     reading four side by side, which is what #298 is about.
//
// NOT tested here, deliberately: that a simulated b = 0 pair carries the same
// wt(respA ^ respB) as a real one.  The VERIFIER checks exactly that since
// v8.0.0, so a simulator regression fails the existing round-trip cases and a
// case asserting it would pass vacuously.
// ---------------------------------------------------------------------------

// sternSolveSyndrome returns any e' with H·e'^T == syndrome, by Gaussian
// elimination over GF(2).  PUBLIC data only.  Free variables stay at zero, so
// the result USUALLY lands near weight n/4 rather than t -- and the exception
// is the whole reason avoidWeight exists (TODO #310).  When all t of the true
// error's positions happen to fall in pivot columns, the free-variables-zero
// solution IS the true error: weight exactly t, and a caller asserting "the
// verifier rejects a wrong-weight witness" would be asserting it of the
// GENUINE one.  That is not rare -- it is ~2^-t, one run in 16 at the n = 64,
// t = 4 this test uses, and it went red in CI.
// avoidWeight XORs KERNEL basis vectors into the solution until its weight
// differs.  A kernel vector preserves H·e'^T exactly, so the caller's
// syndrome-matches control still holds, and the off-weight witness is
// CONSTRUCTED rather than hoped for -- deterministic given the key, with no
// threshold and no retry.  Pass -1 to disable.
func sternSolveSyndrome(H []*BitArray, syndrome *big.Int, n, avoidWeight int) *big.Int {
	rows := make([]*big.Int, len(H))
	rhs := make([]uint, len(H))
	for i := range H {
		rows[i] = new(big.Int).Set(H[i].BigInt())
		rhs[i] = syndrome.Bit(i)
	}
	type piv struct{ col, row int }
	pivots := []piv{}
	row := 0
	for col := n - 1; col >= 0; col-- {
		sel := -1
		for k := row; k < len(rows); k++ {
			if rows[k].Bit(col) == 1 {
				sel = k
				break
			}
		}
		if sel < 0 {
			continue
		}
		rows[row], rows[sel] = rows[sel], rows[row]
		rhs[row], rhs[sel] = rhs[sel], rhs[row]
		for k := 0; k < len(rows); k++ {
			if k != row && rows[k].Bit(col) == 1 {
				rows[k].Xor(rows[k], rows[row])
				rhs[k] ^= rhs[row]
			}
		}
		pivots = append(pivots, piv{col, row})
		row++
	}
	e := new(big.Int)
	for _, pv := range pivots {
		if rhs[pv.row] == 1 {
			e.SetBit(e, pv.col, 1)
		}
	}
	if avoidWeight >= 0 && popcountBig(e) == avoidWeight {
		pivotCol := map[int]bool{}
		for _, pv := range pivots {
			pivotCol[pv.col] = true
		}
		moved := false
		for c := 0; c < n && !moved; c++ {
			if pivotCol[c] {
				continue
			}
			v := new(big.Int).SetBit(new(big.Int), c, 1)
			for _, pv := range pivots {
				if rows[pv.row].Bit(c) == 1 {
					v.SetBit(v, pv.col, 1)
				}
			}
			e.Xor(e, v) // syndrome-preserving: H·v^T == 0
			moved = popcountBig(e) != avoidWeight
		}
		if !moved {
			panic("sternSolveSyndrome: no kernel vector moved the solution off the avoided weight")
		}
	}
	return e
}

// popcountBig is the Hamming weight of a non-negative big.Int.
func popcountBig(x *big.Int) int {
	w := 0
	for _, word := range x.Bits() {
		w += bits.OnesCount(uint(word))
	}
	return w
}

// [55] HPKE-RNL-KEM (TODO #458).  EXACT: three fixed-seed cases whose seeds
// are a byte formula all four ports compute identically -- round trip, z
// ignored on the success path, implicit rejection (differs, deterministic,
// z-dependent) and wrong key.  See the Python harness's [55] for the full
// statement of each assertion.
func rnlKemCaseSeeds(c int) (d, z, m, dOther []byte) {
	f := func(off int) []byte {
		b := make([]byte, 32)
		for j := range b {
			b[j] = byte((c*37 + j + off) & 0xFF)
		}
		return b
	}
	return f(0), f(64), f(128), f(192)
}

// gf2Rank is the rank over GF(2) of byte-string rows (TODO #444).
func gf2Rank(rows [][]byte) int {
	r := 0
	for bit := 255; bit >= 0 && r < len(rows); bit-- {
		byteI, mask, p := 31-bit/8, byte(1)<<(bit%8), -1
		for i := r; i < len(rows); i++ {
			if rows[i][byteI]&mask != 0 {
				p = i
				break
			}
		}
		if p < 0 {
			continue
		}
		rows[p], rows[r] = rows[r], rows[p]
		for i := range rows {
			if i != r && rows[i][byteI]&mask != 0 {
				for k := range rows[i] {
					rows[i][k] ^= rows[r][k]
				}
			}
		}
		r++
	}
	return r
}

// testHskeOtp: TODO #444.  Exact, not sampled: T_i read off as E(P = 0, K = e_j).
func testHskeOtp() {
	const cases = 3
	fmt.Println("[56] HSKE-OTP odd step split: full-rank key map + one-time caveat  [SECURITY]")
	zero := NewZero(256)
	rowsOtp, rowsHske := make([][]byte, 256), make([][]byte, 256)
	for j := 0; j < 256; j++ {
		kb := make([]byte, 32)
		kb[31-j/8] = byte(1) << (j % 8)
		K, _ := TryFromBytes(kb, 256)
		rowsOtp[j] = HskeOtpEncrypt(zero, K).Bytes()
		rowsHske[j] = FscxRevolve(zero, K, 64).Bytes() // the control: hske's own split
	}
	rankOtp, rankHske := gf2Rank(rowsOtp), gf2Rank(rowsHske)
	nRt, n2tp := 0, 0
	for c := 0; c < cases; c++ {
		f := func(off int) *BitArray {
			b := make([]byte, 32)
			for j := range b {
				b[j] = byte(c*37 + j + off)
			}
			x, _ := TryFromBytes(b, 256)
			return x
		}
		P, K, P2 := f(0), f(64), f(128)
		E, E2 := HskeOtpEncrypt(P, K), HskeOtpEncrypt(P2, K)
		if HskeOtpDecrypt(E, K).Equal(P) {
			nRt++
		}
		if HskeOtpDecrypt(E.Xor(E2), zero).Equal(P.Xor(P2)) { // key reuse: P1 ^ P2
			n2tp++
		}
	}
	ok := rankOtp == 256 && rankHske == 130 && nRt == cases && n2tp == cases
	verdict := "FAIL"
	if ok {
		verdict = "PASS"
	}
	fmt.Printf("    key-map rank: hske-otp=%d/256 (256 means no leak)  control hske=%d (130 means a 126-bit leak)\n",
		rankOtp, rankHske)
	fmt.Printf("    cases=%d  round-trip=%d/%d  key-reuse leaks P1^P2=%d/%d  [%s]\n\n",
		cases, nRt, cases, n2tp, cases, verdict)
}

func testRnlKem() {
	const cases = 3
	fmt.Println("[55] HPKE-RNL-KEM round trip + implicit rejection + wrong key  [PQC]")
	flips := [cases]int{0, RnlKemUBytes + 20, RnlKemCTBytes - 1}
	nRt, nZi, nRd, nRdet, nRz, nWk := 0, 0, 0, 0, 0, 0
	errs := 0
	dec := func(sk, ct []byte) []byte {
		k, err := RnlKemDecap(sk, ct)
		if err != nil {
			errs++
		}
		return k
	}
	for c := 0; c < cases; c++ {
		d, z, m, dOther := rnlKemCaseSeeds(c)
		pk, sk := RnlKemKeygenDet(d, z)
		_, skO := RnlKemKeygenDet(dOther, z)
		skZ2 := append([]byte{}, d...)
		for _, b := range z {
			skZ2 = append(skZ2, b^0xFF)
		}
		ct, K, err := RnlKemEncapDet(pk, m)
		if err != nil {
			errs++
			continue
		}
		bad := append([]byte{}, ct...)
		bad[flips[c]] ^= 0x01
		K1 := dec(sk, bad)
		if bytes.Equal(dec(sk, ct), K) {
			nRt++
		}
		if bytes.Equal(dec(skZ2, ct), K) {
			nZi++
		}
		if !bytes.Equal(K1, K) {
			nRd++
		}
		if bytes.Equal(dec(sk, bad), K1) {
			nRdet++
		}
		if !bytes.Equal(dec(skZ2, bad), K1) {
			nRz++
		}
		if !bytes.Equal(dec(skO, ct), K) {
			nWk++
		}
	}
	ok := errs == 0 && nRt == cases && nZi == cases && nRd == cases &&
		nRdet == cases && nRz == cases && nWk == cases
	verdict := "FAIL"
	if ok {
		verdict = "PASS"
	}
	fmt.Printf("    cases=%d  round-trip=%d/%d  z-ignored-on-success=%d/%d\n",
		cases, nRt, cases, nZi, cases)
	fmt.Printf("    rejection: differs=%d/%d  deterministic=%d/%d  z-dependent=%d/%d  "+
		"wrong-key differs=%d/%d  [%s]\n\n",
		nRd, cases, nRdet, cases, nRz, cases, nWk, cases, verdict)
}

func testSternWitnessBinding() {
	fmt.Println("[53] Stern-F witness binding + ring commitment distinctness  [SECURITY]")
	n := 64
	t := n * SdfT / 256
	if t < 2 {
		t = 2
	}
	rounds := 12
	// ITS OWN ROUND COUNT (TODO #310), for CLAUDE.md's standing reason: the
	// verifier binds wt(e) only on b = 0 rounds, so a wrong-weight witness
	// survives whenever the challenge string happens to contain none of them
	// -- (2/3)^rounds, which is 0.77% at the rounds = 12 the ring half uses,
	// i.e. one run in 130, and it went red in CI.  Measured: 3 acceptances in
	// 400 trials, and all 3 were exactly the 3 no-b=0 challenge strings.  At
	// 64 it is 5.4e-12 ((2/3)^64 -- a hand-computed 5.5e-11 stood here and in
	// the other three ports until TODO #319 derived it from source).
	forgeRounds := 64

	seed, e, syn := SternFKeygen(n)
	msg := NewRandBitArray(n)
	honest := HpksSternFSign(msg, e, seed, forgeRounds)
	honestOK := HpksSternFVerify(msg, honest, seed, syn)

	H := SternBuildH(seed)
	eForged := NewBitArray(n, sternSolveSyndrome(H, syn, n, t))
	solved := SternSyndrome(seed, eForged).Cmp(syn) == 0
	offWeight := eForged.Popcount() != t
	forged := HpksSternFSign(msg, eForged, seed, forgeRounds)
	forgedOK := HpksSternFVerify(msg, forged, seed, syn)

	k := 3
	ring := make([]RingMember, k)
	es := make([][]byte, k)
	for i := 0; i < k; i++ {
		sd, ei, sy := SternFKeygen(n)
		ring[i] = RingMember{Seed: sd.Bytes(), Syndrome: SternSyndromeBE(sy, n)}
		es[i] = ei.Bytes()
	}
	j := 1
	rmsg := NewRandBitArray(256).Bytes()
	rsig, rerr := HpksSternRingSign(rmsg, es[j], j, ring, n, rounds)
	ringOK := rerr == nil && HpksSternRingVerify(rmsg, rsig, ring, n, rounds)
	// TODO #415: the signature carries D and, per round, ONE unopened
	// commitment; all rounds + 1 must differ (fresh randomness every round).
	seen := map[string]bool{}
	dups := 0
	if rerr == nil {
		vlen := k*(n/8) + (k+7)/8
		un := [][]byte{rsig[:32]}
		pos := 36 // D, then the grinding counter (TODO #500)
		for _, b := range HpksSternRingChallenges(rsig, rounds) {
			un = append(un, rsig[pos:pos+32])
			if b == 0 {
				pos += 96 + 2*vlen
			} else {
				pos += 96 + vlen
			}
		}
		for _, c := range un {
			if seen[string(c)] {
				dups++
			}
			seen[string(c)] = true
		}
	}

	ok := honestOK && solved && offWeight && !forgedOK && ringOK && dups == 0
	status := "FAIL"
	if ok {
		status = "PASS"
	}
	fmt.Printf("    n=%d rounds=%d  honest=%v  forged-witness wt=%d (t=%d) syndrome-matches=%v  forgery-accepted=%v\n",
		n, forgeRounds, honestOK, eForged.Popcount(), t, solved, forgedOK)
	fmt.Printf("    ring k=%d verified=%v  repeated commitments=%d/%d  [%s]\n\n",
		k, ringOK, dups, rounds+1, status)
}

// [52] The QC-MDPC PRF's seed expansion (TODO #277).
//
// A four-way PINNED vector, and it exists because the four languages did not
// agree.  C XORed the counter into the TOP four bytes of the seed while
// Python, Go and Java XORed it into the LOW bits, so the FIRST 256-bit block
// agreed -- ctr is 0 there -- and every block after it did not.  Nothing
// caught a 3-1 split for the life of the protocol: the seed is freshly random
// at every keygen, only the resulting key travels on the wire, and no vector
// ever asked one language to reproduce another's expansion of a given seed.
// Hence a vector rather than a round-trip.
//
// Case (b) is deliberately the SECOND support drawn from one PRF, not the
// first: the first is one block and would have passed throughout.  It is read
// out of QcMdpcKeygen because that is the real consumer of a two-support draw.
// That carries an assumption worth stating: keygen RETRIES on the weak-key
// screen and on a non-invertible h0, so these two supports are the first
// ACCEPTED pair, not simply the first two drawn.  They coincide at the deployed
// parameters (checked when TODO #276 moved them); if a future set makes the
// first draw fail the screen, this case diverges from the other three languages,
// which draw from the PRF directly.
var (
	qcprfExpA = []int{
		0, 176, 178, 662, 850, 1264, 1593, 1779, 1858, 2350, 2469, 2600, 2987,
		3186, 3212, 3398, 3666, 3910, 3915, 4648, 4711, 5007, 5061, 5167,
		5434, 5645, 6096, 6231, 6246, 6461, 6492, 6521, 6844, 7123, 7332,
		7347, 7360, 7412, 7503, 7820, 7994, 8072, 8745, 8754, 8918, 9159,
		9297, 9422, 9539, 9546, 9671, 9849, 9887, 10014, 10123, 10258, 10275,
		10298, 10652, 10799, 10839, 10869, 11002, 11086, 11239, 11289, 11290,
		11870, 12072, 12192, 12256,
	}
	qcprfExpB = []int{
		139, 169, 503, 600, 719, 779, 1908, 1924, 2306, 2372, 2400, 2419,
		2495, 2528, 2590, 3089, 3455, 3788, 3833, 4002, 4122, 4263, 4389,
		4638, 4859, 4981, 5074, 5135, 5495, 5697, 5761, 5995, 6211, 6373,
		6413, 6473, 6482, 6651, 6756, 7130, 7258, 7496, 7706, 7889, 8079,
		8194, 8228, 8269, 8573, 8853, 9275, 9726, 9767, 9827, 9903, 10102,
		10317, 10335, 10343, 10402, 10742, 10873, 11340, 11557, 11601, 11728,
		11801, 11960, 11981, 12062, 12236,
	}
	qcprfExpC = []int{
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
		23562, 23612, 23880, 24124, 24145, 24193, 24304, 24385,
	}
	qcprfExpD = []int{15116, 23126, 24012, 26239, 42936, 55252, 63878, 76470, 76783, 79122}
	// the draw width is a function of the modulus, not a constant
	qcprfWidths = [][2]int{{523, 2}, {1046, 2}, {12323, 2}, {24646, 2},
		{49318, 2}, {81946, 3}, {1 << 24, 3}, {(1 << 24) + 1, 4}}
)

func qcprfPassFail(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}

func qcprfEqual(a, b []int) bool {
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

func qcprfSorted(v []int) []int {
	out := append([]int(nil), v...)
	sort.Ints(out)
	return out
}

func testQcprfSeedExpansion() {
	fmt.Println("[52] QC-MDPC PRF seed expansion (cross-language vector)")
	seed1 := make([]byte, 32)
	seed1[31] = 1
	sup0, sup1, _, _, _ := QcMdpcKeygen(seed1)
	badA := !qcprfEqual(qcprfSorted(sup0), qcprfExpA)
	badB := !qcprfEqual(qcprfSorted(sup1), qcprfExpB)

	// (c) the encapsulation modulus, 2r
	c, _ := QcMdpcPrfDraw(big.NewInt(1), 2*QcMdpcR, QcMdpcT)
	badC := !qcprfEqual(qcprfSorted(c), qcprfExpC)

	// (d) past the old 16-bit ceiling: terminates, and agrees with the others.
	// The 16-bit-only sampler could not serve this modulus and did not refuse
	// either -- its acceptance limit was zero, so it spun forever.
	d, _ := QcMdpcPrfDraw(big.NewInt(7), 81946, 10)
	badD := !qcprfEqual(qcprfSorted(d), qcprfExpD)

	badW := 0
	for _, w := range qcprfWidths {
		if _, nb := QcMdpcPrfDraw(big.NewInt(3), w[0], 1); nb != w[1] {
			badW++
		}
	}
	ok := !badA && !badB && !badC && !badD && badW == 0
	fmt.Printf("    seed-1 first=%v second=%v  2r=%v  widths=%d  m=81946=%v  [%s]\n\n",
		!badA, !badB, !badC, badW, !badD, qcprfPassFail(ok))
}

func testQcmdpcWeakKeyScreen() {
	fmt.Println("[51] QC-MDPC weak-key screen (distance spectrum)  [SECURITY]")
	N := testRounds(50)
	badAccept, badReject, nRun, wrapMissed := 0, 0, 0, 0
	for i := 0; i < N; i++ {
		nRun++
		// (a) accept-control.  Without it a screen that rejects EVERYTHING
		//     scores a perfect pass on (b)-(f).  qcSupBound sits exactly on the
		//     threshold, so this is also the boundary from below.
		if !QcMdpcKeyIsStrong(qcSupBound, qcSupBound) {
			badReject++
		}
		// (b) the arithmetic progression the screen exists to reject.
		if QcMdpcKeyIsStrong(qcSupAP1, qcSupBound) {
			badAccept++
		}
		// (c) the same multiplicity at a non-unit step.
		if QcMdpcKeyIsStrong(qcSupAP35, qcSupBound) {
			badAccept++
		}
		// (d) the boundary from above -- one element moved from (a).
		if QcMdpcKeyIsStrong(qcSupOver, qcSupBound) {
			badAccept++
		}
		// (e) BOTH supports must be screened.  A predicate testing sup0 twice,
		//     or sup1 twice, passes (a)-(d) and fails exactly here.
		if QcMdpcKeyIsStrong(qcSupBound, qcSupOver) {
			badAccept++
		}
		// (f) the cyclic-distance discriminator, counted separately so a
		//     failure names its cause instead of incrementing a total.
		if QcMdpcKeyIsStrong(qcSupWrap, qcSupBound) {
			wrapMissed++
		}
	}
	// What keygen PRODUCES must be what the screen ACCEPTS -- no pinned vector
	// can assert that.
	keygenOK := 0
	for i := 0; i < 8; i++ {
		sup0, sup1, _, _, _ := QcMdpcKeygen(nil)
		if QcMdpcKeyIsStrong(sup0, sup1) {
			keygenOK++
		}
	}
	ok := badAccept == 0 && badReject == 0 && wrapMissed == 0 && keygenOK == 8
	verdict := "PASS"
	if !ok {
		verdict = "FAIL"
	}
	fmt.Printf("    n=%d  bad accepts=%d  bad rejects=%d  cyclic-fold misses=%d  "+
		"keygen accepted=%d/8  [%s]\n\n",
		nRun, badAccept, badReject, wrapMissed, keygenOK, verdict)
}

func testWeakKeyRejection() {
	fmt.Println("[45] Weak-key & malformed-input rejection (identity pubkey, " +
		"zero/degenerate elements, tampered syndrome/AEAD)  [SECURITY]")
	size := 256
	sternN := 32
	N := testRounds(10)
	okHkex, okHpks, okHpke, okHpkeDec := 0, 0, 0, 0
	okAeadTamper, okAeadKeySwap := 0, 0
	okV2Weak := 0
	zero := newBA(size, big.NewInt(0))
	one := newBA(size, big.NewInt(1))

	// HPKS-Stern-F: an honestly-generated signature must be rejected when
	// verified against a corrupted (flipped-bit) syndrome.  This one runs on
	// its own fixed budget rather than N times, because it is the only check
	// here whose outcome is probabilistic (TODO #233): a bad syndrome is
	// caught only on a b=2 round -- b=2 is the ONLY branch of the verifier
	// that references the syndrome at all -- so a forgery slips through with
	// probability (2/3)^rounds per trial.  THIS LINE SAID "the b=0 round"
	// until TODO #320, as did the C and Python copies; Java's said b=2 and
	// was right, and the verifier settles it.  The NUMBER is (2/3)^rounds
	// either way, which is why no check and no flake could ever have caught
	// it; MEASURED witness-exact at a reduced round count in
	// spec/measure_sampled_rates.py.  At the old rounds=8 that is 3.90%
	// -- measured 6/200 -- which made the whole of [45] fail 38.5% of the
	// time at N=10.  sternRounds=32 (matching the C harness's compile-time
	// SDF_ROUNDS) drops it to (2/3)^32 = 2.4e-6 -- ~8000x less likely to flake,
	// and cheaper in total too: 2.08s for sternTrials=2 against 2.86s for the
	// old ten (measured in the Python harness; Go is faster but same shape).
	const sternRounds, sternTrials = 32, 2
	okStern := 0
	for t := 0; t < sternTrials; t++ {
		seed, e, syndrome := SternFKeygen(sternN)
		msgS := randBA(sternN)
		sig := HpksSternFSign(msgS, e, seed, sternRounds)
		syndromeBad := new(big.Int).Xor(syndrome, big.NewInt(1))
		if HpksSternFVerify(msgS, sig, seed, syndrome) &&
			!HpksSternFVerify(msgS, sig, seed, syndromeBad) {
			okStern++
		}
	}

	// Start the -t budget *after* the Stern block, not before.  It is a fixed
	// two-trial cost, and charging it to the loop's cap let it consume the
	// whole 2.0s on a slow host -- observed once in the Python harness, as
	// "SKIP (no iterations completed)", which silently skipped this test's
	// seven other checks.  The loop now gets exactly the budget it had
	// before (TODO #233).
	t0 := time.Now()
	for i := 0; i < N; i++ {
		// HKEX-GF: a peer public key of 0 or 1 (identity) must be refused
		// before agreement -- either collapses the shared secret to a
		// constant independent of the caller's own private key.
		myPriv := randBA(size)
		if _, ok0 := HkexGfAgree(myPriv, zero); !ok0 {
			if _, ok1 := HkexGfAgree(myPriv, one); !ok1 {
				okHkex++
			}
		}

		// HPKS: an attacker who picks s at random and sets R=g^s can make
		// any (msg, pub=identity) triple satisfy the raw Schnorr equation.
		// The hardened verifier must reject pub in {0, 1} regardless.
		sForged := randBA(size)
		g := GfGenBA(size)
		rForged := GfPow(g, sForged)
		msg := randBA(size)
		if !HpksVerify(msg, zero, rForged, sForged) &&
			!HpksVerify(msg, one, rForged, sForged) {
			okHpks++
		}

		// HPKE: encrypt must refuse an identity/zero recipient pubkey.
		pt := randBA(size)
		if _, _, ok0 := HpkeEncrypt(pt, zero); !ok0 {
			if _, _, ok1 := HpkeEncrypt(pt, one); !ok1 {
				okHpke++
			}
		}

		// HPKE decrypt: an honestly-encrypted ct must still decrypt (sanity),
		// and decrypt must refuse a degenerate ephemeral R.
		priv := randBA(size)
		pub := GfPow(g, priv)
		Rhonest, ct, _ := HpkeEncrypt(pt, pub)
		dec, okDec := HpkeDecrypt(ct, Rhonest, priv)
		_, okDecZero := HpkeDecrypt(ct, zero, priv)
		_, okDecOne := HpkeDecrypt(ct, one, priv)
		if okDec && dec.Equal(pt) && !okDecZero && !okDecOne {
			okHpkeDec++
		}

		// HSKE-NL-A1-AEAD: tampered ciphertext must fail the tag check, and
		// re-using the same (key, nonce) pair for a different plaintext must
		// produce a different tag/ciphertext (no silent keystream reuse).
		{
			aeadKey := NewRandBitArray(256)
			aeadNonce := NewRandBitArray(256)
			ptBytes := make([]byte, 256/8)
			pt2Bytes := make([]byte, 256/8)
			for j := range ptBytes {
				ptBytes[j] = byte(j ^ i)
				pt2Bytes[j] = byte(j ^ i ^ 0xFF)
			}
			ctBuf, tag := HskeNlAeadEncrypt(aeadKey, aeadNonce, nil, ptBytes)
			ctBad := append([]byte{ctBuf[0] ^ 1}, ctBuf[1:]...)
			if _, ok := HskeNlAeadDecrypt(aeadKey, aeadNonce, nil, ctBad, tag); !ok {
				okAeadTamper++
			}
			ct2Buf, _ := HskeNlAeadEncrypt(aeadKey, aeadNonce, nil, pt2Bytes)
			if !bytes.Equal(ctBuf, ct2Buf) {
				okAeadKeySwap++
			}
		}

		// NL-FSCX v2 (TODO #168): keys with delta(K) in {0, 2^(n-1)} make
		// pi_K GF(2)-affine, collapsing HSKE-NL-A2/HPKE-NL to a linear map.
		// At n=256 that is every K divisible by 2^129, plus e.g. K=2^96.
		weak129 := NewBitArray(256, new(big.Int).Lsh(big.NewInt(1), 129))
		weak130 := NewBitArray(256, new(big.Int).Lsh(big.NewInt(1), 130))
		weak96 := NewBitArray(256, new(big.Int).Lsh(big.NewInt(1), 96))
		weakZero := NewBitArray(256, big.NewInt(0))
		goodKey := NewBitArray(256, new(big.Int).Or(NewRandBitArray(256).BigInt(), big.NewInt(1)))
		// TODO #354: the refusal is arc(delta(K)) <= n/4.  K = 1 (delta 2^64) and
		// K = 2^95 (delta 2^253) have arc 1; the two constructed keys sit either
		// side of the cut.  The accept-controls come first.
		arc65 := MustFromHex("8770eab9d82da8c8911f5a4efcbc92d37239911f000000000000000000000000", 256)
		arc64 := MustFromHex("611bb1869a63e203dca5a88338b4bebfd0afcff7000000000000000000000000", 256)
		one := NewBitArray(256, big.NewInt(1))
		weak95 := NewBitArray(256, new(big.Int).Lsh(big.NewInt(1), 95))
		if NlV2KeyIsValid(goodKey) && NlV2KeyIsValid(arc65) &&
			!NlV2KeyIsValid(arc64) && !NlV2KeyIsValid(one) && !NlV2KeyIsValid(weak95) &&
			!NlV2KeyIsValid(weak129) && !NlV2KeyIsValid(weak130) &&
			!NlV2KeyIsValid(weak96) && !NlV2KeyIsValid(weakZero) {
			okV2Weak++
		}

		if timeExceeded(t0) {
			N = i + 1
			break
		}
	}
	status := "PASS"
	if okHkex != N || okHpks != N || okHpke != N || okHpkeDec != N ||
		okStern != sternTrials ||
		okAeadTamper != N || okAeadKeySwap != N || okV2Weak != N {
		status = "FAIL"
	}
	fmt.Printf("    n=%d  hkex_reject=%d/%d  hpks_id_reject=%d/%d"+
		"  hpke_enc_reject=%d/%d  hpke_dec_reject=%d/%d"+
		"  stern_synd_reject=%d/%d  aead_tamper_reject=%d/%d"+
		"  aead_reuse_distinct=%d/%d  v2_weak_key_reject=%d/%d  [%s]\n",
		N, okHkex, N, okHpks, N, okHpke, N, okHpkeDec, N,
		okStern, sternTrials, okAeadTamper, N, okAeadKeySwap, N, okV2Weak, N, status)
	fmt.Println()
}
