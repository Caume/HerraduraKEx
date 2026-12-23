/*  Herradura KEx -- Correctness Tests v1.8.0
    ARM 32-bit Thumb Assembly (GAS) — HKEX-GF, HSKE, HPKS, HPKE,
                                       NL-FSCX v2 inv, HSKE-NL-A2,
                                       HKEX-RNL, HPKS-NL, HPKE-NL,
                                       HPKS-Stern-F, HPKE-Stern-F
    KEYBITS=32; I_VALUE=8; R_VALUE=24; HKEX-RNL N=32, q=65537, p=4096

    Copyright (C) 2024-2026 Omar Alejandro Herrera Reyna
    MIT License / GPL v3.0 — choose either.

    Build: arm-linux-gnueabi-gcc -o herradura_tests_arm tests/suite/herradura_tests.s
    Run:   qemu-arm -L /usr/arm-linux-gnueabi ./herradura_tests_arm
*/

    .syntax unified
    .cpu cortex-a7
    .thumb

    .extern printf
    .extern exit

    .equ I_VALUE,  8
    .equ R_VALUE,  24
    .equ V1_MODE_STEPS, 24   @ 3n/4: NL-FSCX v1's modes, as the four ports (TODO #349)
    .equ RNL_N,    32
    .equ RNL_Q,    65537
    .equ RNL_P,    4096
    .equ RNL_PP,   4
    .equ SDF_N,    32
    .equ SDF_T,    2
    .equ SDF_NROWS,16
    .equ SDF_ROUNDS,4
    .equ RING_DW,  20         /* ring digest words: 8 + 3*SDF_ROUNDS */

/* ------------------------------------------------------------------ */
/* .data                                                               */
/* ------------------------------------------------------------------ */
    .data
    .balign 4

fmt_hdr:  .asciz "=== Herradura KEx -- Correctness Tests (ARM Thumb, KEYBITS=32) ===\n\n"
fmt_t1:   .asciz "[1] HKEX-GF key exchange: sk_alice == sk_bob (20 iterations)\n"
fmt_t2:   .asciz "[2] HSKE encrypt+decrypt round-trip: D == plaintext (100 iterations)\n"
fmt_t3:   .asciz "[3] HPKS Schnorr: g^s * C^e == R (20 iterations)\n"
fmt_t4:   .asciz "[4] HPKE El Gamal: D == plaintext (20 iterations)\n"
fmt_t5:   .asciz "[5] NL-FSCX v2 inverse: v2_inv(v2(A,B),B) == A (20 iterations)\n"
fmt_t6:   .asciz "[6] HSKE-NL-A2 revolve-mode: D == plaintext (20 iterations)\n"
fmt_t7:   .asciz "[7] HKEX-RNL key agreement: KA == KB (10 trials, Peikert reconciliation -- expect 100%)\n"
fmt_t8:   .asciz "[8] HPKS-NL Schnorr: NL challenge g^s*C^e == R (20 iterations)\n"
fmt_t9:   .asciz "[9] HPKE-NL: D == plaintext, NL-FSCX v2 (20 iterations)\n"
fmt_t10:  .asciz "[10] HPKS-NL Eve resistance: random forgery rejected (20 trials)\n"
fmt_t11:  .asciz "[11] HPKS-Stern-F: sign+verify correctness (3 trials, N=32, t=2, rounds=4)\n"
fmt_t12:  .asciz "[12] HPKE-Stern-F: encap+decap KEM (3 trials, N=32, t=2)\n"
fmt_t13:  .asciz "[13] HPKS-Stern-Ring: one Stern proof over a k=2 ring, sign/verify and refusals (3 trials, N=32, rounds=4)\n"
fmt_t13a: .asciz "    %d / 3 ring-verified (either order), %d / 3 refused a changed word and another message\n"
fmt_t13b: .asciz "    wrong secret: %d refused, %d n/a (no b=2 round), %d accepted with a b=2 round\n"
fmt_t13ok: .asciz "    pinned vector (D = 4fb8b39f) matches  [PASS]\n"
fmt_t13bad: .asciz "    FAILED (a count above, or the pinned vector)  [FAIL]\n"
fmt_t14:  .asciz "[14] ZKP-NL (NL-FSCX ZKBoo): prove+verify (3 trials, n=8, R=4)\n"
fmt_t15:  .asciz "[15] FPE (78.A): encrypt/decrypt round-trip (3 trials)\n"
fmt_t16:  .asciz "[16] Tweakable cipher (78.B): encrypt/decrypt round-trip (3 trials)\n"
fmt_t17:  .asciz "[17] Accumulator (78.J): 4-leaf Merkle proof (1 trial)\n"
fmt_t18:  .asciz "[18] v2_weak_key_reject: NL-FSCX v2 short-arc weak-key screen (n=32, 1 trial)\n"

fmt_p20:  .asciz "    20 / 20 passed  [PASS]\n"
fmt_p100: .asciz "    100 / 100 passed  [PASS]\n"
fmt_prnl: .asciz "    10 / 10 agreed (Peikert reconciliation)  [PASS]\n"
fmt_p3v:  .asciz "    3 / 3 verified  [PASS]\n"
fmt_p3k:  .asciz "    3 / 3 keys match  [PASS]\n"
fmt_p3z:  .asciz "    3 / 3 zk-verified  [PASS]\n"
fmt_p3f:  .asciz "    3 / 3 round-trips correct  [PASS]\n"
fmt_p1a:  .asciz "    1 / 1 proof correct  [PASS]\n"
fmt_p1w:  .asciz "    1 / 1 weak-key checks correct  [PASS]\n"
fmt_fail: .asciz "    FAILED  [FAIL]\n"

/* TODO #234 gate.  hprintf below counts every "[FAIL]" that passes through
   it, so a new test only has to print the marker the other 18 already do.
   Call hprintf, never the libc entry point directly: a bare call bypasses
   the counter, and scripts/build_arm.sh rejects one that is not marked GATE-EXEMPT. */
str_fail_marker: .asciz "[FAIL]"
fmt_gate_fail:   .asciz "\n*** FAILED: %d check(s) reported [FAIL] ***\n"
fmt_gate_ok:     .asciz "\n*** OK: no check reported [FAIL] ***\n"

lcg_state:   .word 0x12345678   /* overwritten from /dev/urandom at main() (SA-01) */
str_urandom: .asciz "/dev/urandom"
str_mode_r:  .asciz "r"
lcg_mul:   .word 1664525
lcg_add:   .word 1013904223

rnl_f_ptr: .word 0
rnl_g_ptr: .word 0
rnl_h_ptr: .word 0

/* NTT tables (n=32, q=65537) */
    .align 2
rnl_psi_pow_tab:
    .word 1,8224,65529,65282,64,2040,65025,49217
    .word 4096,65023,32769,4112,65533,32641,32,1020
    .word 65281,57377,2048,65280,49153,2056,65535,49089
    .word 16,510,65409,61457,1024,32640,57345,1028
rnl_psi_inv_pow_tab:
    .word 1,64509,8192,32897,64513,4080,128,65027
    .word 65521,16448,2,63481,16384,257,63489,8160
    .word 256,64517,65505,32896,4,61425,32768,514
    .word 61441,16320,512,63497,65473,255,8,57313
rnl_omega_fwd_tab:
    .word 1,65529,64,65025,4096,32769,65533,32
    .word 65281,2048,49153,65535,16,65409,1024,57345
rnl_omega_inv_tab:
    .word 1,8192,64513,128,65521,2,16384,63489
    .word 256,65505,4,32768,61441,512,65473,8
rnl_inv_n:   .word 63489
rnl_bit_rev_tab:
    .byte 0,16,8,24,4,20,12,28,2,18,10,26,6,22,14,30
    .byte 1,17,9,25,5,21,13,29,3,19,11,27,7,23,15,31

/* ------------------------------------------------------------------ */
/* .bss scratch + RNL poly arrays                                      */
/* ------------------------------------------------------------------ */
    .section .bss
    .balign 4
t_a_priv:  .space 4
t_b_priv:  .space 4
t_C:       .space 4
t_C2:      .space 4
t_sk:      .space 4
t_val:     .space 4
t_key:     .space 4
t_E:       .space 4
t_k:       .space 4
t_R_sc:    .space 4
t_e_sc:    .space 4
t_ae:      .space 4
t_s_sc:    .space 4
t_gs:      .space 4
t_r_e:     .space 4
t_R_e:     .space 4
t_enc_key: .space 4
t_E_e:     .space 4
t_dec_key: .space 4
t_KA:      .space 4
t_KB:      .space 4
t_hint_A:  .space 4
g_failures: .space 4

rnl_m_base:  .space 128
rnl_a_rand:  .space 128
rnl_m_blind: .space 128
rnl_s_A:     .space 128
rnl_s_B:     .space 128
rnl_C_A:     .space 128
rnl_C_B:     .space 128
rnl_tmp:     .space 128
rnl_tmp2:    .space 128
rnl_fa:      .space 128
rnl_ga:      .space 128
rnl_ha:      .space 128
/* Stern-F test temporaries */
t_sdf_seed:    .space 4
t_sdf_syn:     .space 4
t_sdf_e:       .space 4
t_sdf_msg:     .space 4
t_sdf_K_enc:   .space 4
t_sdf_K_dec:   .space 4
t_sdf_e_prime: .space 4
t_sdf_ct:      .space 4
sdf_perm:      .space 32
sdf_c0:        .space 16
sdf_c1:        .space 16
sdf_c2:        .space 16
sdf_b:         .space 16
sdf_respA:     .space 16
sdf_respB:     .space 16
sdf_r_tmp:     .space 16
sdf_y_tmp:     .space 16
sdf_pi_tmp:    .space 16
sdf_sr_tmp:    .space 16
sdf_sy_tmp:    .space 16
sdf_chals_tmp: .space 16
/* HPKS-Stern-Ring (TODO #424) scratch: k=2, rounds=4 */
    .balign 4
ring_in:      .space 16   /* the ring as given: seed0, syn0, seed1, syn1 */
ring_canon:   .space 16   /* sorted by (seed, syndrome) */
ring_msg:     .space 4
ring_e:       .space 4    /* the signer's secret */
ring_j:       .space 4    /* its index in ring_in */
ring_tau:     .space 4    /* block shuffle bit */
ring_z:       .space 12   /* witness (x0, x1, c) */
ring_v:       .space 12   /* verify: PI z / PI v */
ring_hw:      .space 16   /* hash input words */
ring_cw:      .space 8    /* challenge hash input (D, ctr) */
ring_b:       .space 16   /* challenges[0..3] */
ring_r:       .space 48   /* r[4][3] */
ring_y:       .space 48   /* y[4][3] = z ^ r */
ring_pr:      .space 48   /* PI r */
ring_py:      .space 48   /* PI y */
ring_ps:      .space 16   /* permutation seeds */
ring_s1:      .space 16   /* c1 salts */
ring_s2:      .space 16   /* c2 salts */
ring_dbuf:    .space 80   /* digest input: 8 header words + 3 commitments/round */
ring_sig:     .space 148  /* D + 4 rounds x 9 words */
ring_perm:    .space 64   /* pi_0, pi_1 */
t13_cnt:      .space 20   /* [13]: accepted, refused, wrong secret refused / n/a / accepted */
t13_e:        .space 12   /* [13]: ea, eb, msg */
/* ZKP-NL scratch (NL-FSCX ZKBoo; n=8, R=4) */
zkp_all_sh:  .space 48
zkp_all_tp:  .space 48
zkp_all_out: .space 48
zkp_all_gv:  .space 84
zkp_coms:    .space 48
zkp_e:       .space 4
zkp_sh1:     .space 16
zkp_tp1:     .space 16
zkp_out1:    .space 16
zkp_sh2:     .space 16
zkp_tp2:     .space 16
zkp_out2:    .space 16
zkp_gv1:     .space 28
zkp_gv2:     .space 28
zkp_ev_sh:   .space 12
zkp_ev_tp:   .space 12
zkp_ev_B:    .space 4
zkp_ev_out:  .space 12
zkp_ev_ci:   .space 12
zkp_ev_ss:   .space 12
zkp_ev_ri:   .space 12
zkp_ev_ao:   .space 12

/* ------------------------------------------------------------------ */
/* .text                                                               */
/* ------------------------------------------------------------------ */
    .text
    .global main
    .thumb_func
main:
    push    {r4-r11, lr}

    @ SA-01: seed lcg_state from /dev/urandom (fallback: keep default if open fails)
    ldr     r0, =str_urandom
    ldr     r1, =str_mode_r
    bl      fopen
    cmp     r0, #0
    beq     tests_prng_seeded
    mov     r4, r0
    ldr     r0, =lcg_state
    mov     r1, #4
    mov     r2, #1
    mov     r3, r4
    bl      fread
    mov     r0, r4
    bl      fclose
tests_prng_seeded:

    ldr     r0, =fmt_hdr
    bl      hprintf

    /* ================================================================ [1] HKEX-GF (20 iter) */
    ldr     r0, =fmt_t1
    bl      hprintf
    mov     r10, #20
    mov     r11, #0
t1_loop:
    bl      prng_next
    orr     r0, r0, #1
    ldr     r3, =t_a_priv
    str     r0, [r3]
    bl      prng_next
    orr     r0, r0, #1
    ldr     r3, =t_b_priv
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_a_priv
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_C
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_b_priv
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_C2
    str     r0, [r3]
    ldr     r0, =t_C2
    ldr     r0, [r0]
    ldr     r1, =t_a_priv
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_sk
    str     r0, [r3]
    ldr     r0, =t_C
    ldr     r0, [r0]
    ldr     r1, =t_b_priv
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r1, =t_sk
    ldr     r1, [r1]
    cmp     r0, r1
    bne     t1_skip
    add     r11, r11, #1
t1_skip:
    subs    r10, r10, #1
    bne     t1_loop
    cmp     r11, #20
    bne     t1_fail
    ldr     r0, =fmt_p20
    bl      hprintf
    b       t1_done
t1_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t1_done:

    /* ================================================================ [2] HSKE (100 iter) */
    ldr     r0, =fmt_t2
    bl      hprintf
    mov     r10, #100
    mov     r11, #0
t2_loop:
    bl      prng_next
    ldr     r3, =t_val
    str     r0, [r3]
    bl      prng_next
    ldr     r3, =t_key
    str     r0, [r3]
    ldr     r0, =t_val
    ldr     r0, [r0]
    ldr     r1, =t_key
    ldr     r1, [r1]
    mov     r2, #I_VALUE
    bl      fscx_revolve
    ldr     r3, =t_E
    str     r0, [r3]
    ldr     r0, =t_E
    ldr     r0, [r0]
    ldr     r1, =t_key
    ldr     r1, [r1]
    mov     r2, #R_VALUE
    bl      fscx_revolve
    ldr     r1, =t_val
    ldr     r1, [r1]
    cmp     r0, r1
    bne     t2_skip
    add     r11, r11, #1
t2_skip:
    subs    r10, r10, #1
    bne     t2_loop
    cmp     r11, #100
    bne     t2_fail
    ldr     r0, =fmt_p100
    bl      hprintf
    b       t2_done
t2_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t2_done:

    /* ================================================================ [3] HPKS Schnorr (20 iter) */
    ldr     r0, =fmt_t3
    bl      hprintf
    mov     r10, #20
    mov     r11, #0
t3_loop:
    bl      prng_next
    orr     r0, r0, #1
    ldr     r3, =t_a_priv
    str     r0, [r3]
    bl      prng_next
    ldr     r3, =t_val
    str     r0, [r3]
    bl      prng_next
    ldr     r3, =t_k
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_a_priv
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_C
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_k
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_R_sc
    str     r0, [r3]
    ldr     r0, =t_R_sc
    ldr     r0, [r0]
    ldr     r1, =t_val
    ldr     r1, [r1]
    mov     r2, #8
    bl      fscx_revolve
    ldr     r3, =t_e_sc
    str     r0, [r3]
    ldr     r4, =t_a_priv
    ldr     r4, [r4]
    ldr     r5, =t_e_sc
    ldr     r5, [r5]
    umull   r6, r7, r4, r5
    adds    r6, r6, r7
    it      cs
    addcs   r6, r6, #1
    ldr     r3, =t_ae
    str     r6, [r3]
    ldr     r4, =t_k
    ldr     r4, [r4]
    subs    r4, r4, r6
    it      cc
    subcc   r4, r4, #1
    ldr     r3, =t_s_sc
    str     r4, [r3]
    mov     r0, #3
    ldr     r1, =t_s_sc
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_gs
    str     r0, [r3]
    ldr     r0, =t_C
    ldr     r0, [r0]
    ldr     r1, =t_e_sc
    ldr     r1, [r1]
    bl      gf_pow_32
    mov     r1, r0
    ldr     r0, =t_gs
    ldr     r0, [r0]
    bl      gf_mul_32
    ldr     r1, =t_R_sc
    ldr     r1, [r1]
    cmp     r0, r1
    bne     t3_skip
    add     r11, r11, #1
t3_skip:
    subs    r10, r10, #1
    bne     t3_loop
    cmp     r11, #20
    bne     t3_fail
    ldr     r0, =fmt_p20
    bl      hprintf
    b       t3_done
t3_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t3_done:

    /* ================================================================ [4] HPKE El Gamal (20 iter) */
    ldr     r0, =fmt_t4
    bl      hprintf
    mov     r10, #20
    mov     r11, #0
t4_loop:
    bl      prng_next
    orr     r0, r0, #1
    ldr     r3, =t_a_priv
    str     r0, [r3]
    bl      prng_next
    ldr     r3, =t_val
    str     r0, [r3]
    bl      prng_next
    orr     r0, r0, #1
    ldr     r3, =t_r_e
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_a_priv
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_C
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_r_e
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_R_e
    str     r0, [r3]
    ldr     r0, =t_C
    ldr     r0, [r0]
    ldr     r1, =t_r_e
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_enc_key
    str     r0, [r3]
    ldr     r0, =t_val
    ldr     r0, [r0]
    ldr     r1, =t_enc_key
    ldr     r1, [r1]
    mov     r2, #I_VALUE
    bl      fscx_revolve
    ldr     r3, =t_E_e
    str     r0, [r3]
    ldr     r0, =t_R_e
    ldr     r0, [r0]
    ldr     r1, =t_a_priv
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_dec_key
    str     r0, [r3]
    ldr     r0, =t_E_e
    ldr     r0, [r0]
    ldr     r1, =t_dec_key
    ldr     r1, [r1]
    mov     r2, #R_VALUE
    bl      fscx_revolve
    ldr     r1, =t_val
    ldr     r1, [r1]
    cmp     r0, r1
    bne     t4_skip
    add     r11, r11, #1
t4_skip:
    subs    r10, r10, #1
    bne     t4_loop
    cmp     r11, #20
    bne     t4_fail
    ldr     r0, =fmt_p20
    bl      hprintf
    b       t4_done
t4_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t4_done:

    /* ================================================================ [5] NL-FSCX v2 inv (20 iter) */
    ldr     r0, =fmt_t5
    bl      hprintf
    mov     r10, #20
    mov     r11, #0
t5_loop:
    bl      prng_next
    ldr     r3, =t_val
    str     r0, [r3]
    bl      prng_next
    ldr     r3, =t_key
    str     r0, [r3]
    ldr     r0, =t_val
    ldr     r0, [r0]
    ldr     r1, =t_key
    ldr     r1, [r1]
    mov     r2, #I_VALUE
    bl      nl_fscx_revolve_v2
    ldr     r3, =t_E
    str     r0, [r3]
    ldr     r0, =t_E
    ldr     r0, [r0]
    ldr     r1, =t_key
    ldr     r1, [r1]
    mov     r2, #I_VALUE
    bl      nl_fscx_revolve_v2_inv
    ldr     r1, =t_val
    ldr     r1, [r1]
    cmp     r0, r1
    bne     t5_skip
    add     r11, r11, #1
t5_skip:
    subs    r10, r10, #1
    bne     t5_loop
    cmp     r11, #20
    bne     t5_fail
    ldr     r0, =fmt_p20
    bl      hprintf
    b       t5_done
t5_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t5_done:

    /* ================================================================ [6] HSKE-NL-A2 (20 iter) */
    ldr     r0, =fmt_t6
    bl      hprintf
    mov     r10, #20
    mov     r11, #0
t6_loop:
    bl      prng_next
    ldr     r3, =t_val
    str     r0, [r3]
    bl      prng_next
    ldr     r3, =t_key
    str     r0, [r3]
    ldr     r0, =t_val
    ldr     r0, [r0]
    ldr     r1, =t_key
    ldr     r1, [r1]
    mov     r2, #I_VALUE
    bl      nl_fscx_revolve_v2
    ldr     r3, =t_E
    str     r0, [r3]
    ldr     r0, =t_E
    ldr     r0, [r0]
    ldr     r1, =t_key
    ldr     r1, [r1]
    mov     r2, #I_VALUE
    bl      nl_fscx_revolve_v2_inv
    ldr     r1, =t_val
    ldr     r1, [r1]
    cmp     r0, r1
    bne     t6_skip
    add     r11, r11, #1
t6_skip:
    subs    r10, r10, #1
    bne     t6_loop
    cmp     r11, #20
    bne     t6_fail
    ldr     r0, =fmt_p20
    bl      hprintf
    b       t6_done
t6_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t6_done:

    /* ================================================================ [7] HKEX-RNL (10 trials) */
    ldr     r0, =fmt_t7
    bl      hprintf
    ldr     r0, =rnl_m_base
    bl      rnl_m_poly
    mov     r10, #10
    mov     r11, #0
t7_loop:
    ldr     r0, =rnl_a_rand
    bl      rnl_rand_poly
    ldr     r0, =rnl_h_ptr
    ldr     r1, =rnl_m_blind
    str     r1, [r0]
    ldr     r0, =rnl_f_ptr
    ldr     r1, =rnl_m_base
    str     r1, [r0]
    ldr     r0, =rnl_g_ptr
    ldr     r1, =rnl_a_rand
    str     r1, [r0]
    bl      rnl_poly_add
    ldr     r0, =rnl_s_A
    ldr     r1, =rnl_C_A
    ldr     r2, =rnl_m_blind
    bl      rnl_keygen
    ldr     r0, =rnl_s_B
    ldr     r1, =rnl_C_B
    ldr     r2, =rnl_m_blind
    bl      rnl_keygen
    ldr     r0, =rnl_s_A
    ldr     r1, =rnl_C_B
    bl      rnl_agree_full          @ r0=KA, r1=hint_A
    ldr     r3, =t_KA
    str     r0, [r3]
    ldr     r3, =t_hint_A
    str     r1, [r3]
    ldr     r0, =rnl_s_B
    ldr     r1, =rnl_C_A
    ldr     r2, =t_hint_A
    ldr     r2, [r2]
    bl      rnl_agree_recv          @ r0=KB
    ldr     r3, =t_KB
    str     r0, [r3]
    ldr     r0, =t_KA
    ldr     r0, [r0]
    ldr     r1, =t_KB
    ldr     r1, [r1]
    cmp     r0, r1
    bne     t7_skip
    add     r11, r11, #1
t7_skip:
    subs    r10, r10, #1
    bne     t7_loop
    cmp     r11, #10
    blt     t7_fail
    ldr     r0, =fmt_prnl
    bl      hprintf
    b       t7_done
t7_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t7_done:

    /* ================================================================ [8] HPKS-NL Schnorr (20 iter) */
    ldr     r0, =fmt_t8
    bl      hprintf
    mov     r10, #20
    mov     r11, #0
t8_loop:
    bl      prng_next
    orr     r0, r0, #1
    ldr     r3, =t_a_priv
    str     r0, [r3]
    bl      prng_next
    ldr     r3, =t_val
    str     r0, [r3]
    bl      prng_next
    ldr     r3, =t_k
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_a_priv
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_C
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_k
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_R_sc
    str     r0, [r3]
    ldr     r0, =t_R_sc
    ldr     r0, [r0]
    ldr     r1, =t_val
    ldr     r1, [r1]
    bl      hpks_nl_challenge_32    @ e = HFSCX-32(TAG, R, msg)  (TODO #348)
    ldr     r3, =t_e_sc
    str     r0, [r3]
    ldr     r4, =t_a_priv
    ldr     r4, [r4]
    ldr     r5, =t_e_sc
    ldr     r5, [r5]
    umull   r6, r7, r4, r5
    adds    r6, r6, r7
    it      cs
    addcs   r6, r6, #1
    ldr     r3, =t_ae
    str     r6, [r3]
    ldr     r4, =t_k
    ldr     r4, [r4]
    subs    r4, r4, r6
    it      cc
    subcc   r4, r4, #1
    ldr     r3, =t_s_sc
    str     r4, [r3]
    mov     r0, #3
    ldr     r1, =t_s_sc
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_gs
    str     r0, [r3]
    ldr     r0, =t_C
    ldr     r0, [r0]
    ldr     r1, =t_e_sc
    ldr     r1, [r1]
    bl      gf_pow_32
    mov     r1, r0
    ldr     r0, =t_gs
    ldr     r0, [r0]
    bl      gf_mul_32
    ldr     r1, =t_R_sc
    ldr     r1, [r1]
    cmp     r0, r1
    bne     t8_skip
    add     r11, r11, #1
t8_skip:
    subs    r10, r10, #1
    bne     t8_loop
    cmp     r11, #20
    bne     t8_fail
    ldr     r0, =fmt_p20
    bl      hprintf
    b       t8_done
t8_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t8_done:

    /* ================================================================ [9] HPKE-NL (20 iter) */
    ldr     r0, =fmt_t9
    bl      hprintf
    mov     r10, #20
    mov     r11, #0
t9_loop:
    bl      prng_next
    orr     r0, r0, #1
    ldr     r3, =t_a_priv
    str     r0, [r3]
    bl      prng_next
    ldr     r3, =t_val
    str     r0, [r3]
    bl      prng_next
    orr     r0, r0, #1
    ldr     r3, =t_r_e
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_a_priv
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_C
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_r_e
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_R_e
    str     r0, [r3]
    ldr     r0, =t_C
    ldr     r0, [r0]
    ldr     r1, =t_r_e
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_enc_key
    str     r0, [r3]
    ldr     r0, =t_val
    ldr     r0, [r0]
    ldr     r1, =t_enc_key
    ldr     r1, [r1]
    mov     r2, #I_VALUE
    bl      nl_fscx_revolve_v2
    ldr     r3, =t_E_e
    str     r0, [r3]
    ldr     r0, =t_R_e
    ldr     r0, [r0]
    ldr     r1, =t_a_priv
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_dec_key
    str     r0, [r3]
    ldr     r0, =t_E_e
    ldr     r0, [r0]
    ldr     r1, =t_dec_key
    ldr     r1, [r1]
    mov     r2, #I_VALUE
    bl      nl_fscx_revolve_v2_inv
    ldr     r1, =t_val
    ldr     r1, [r1]
    cmp     r0, r1
    bne     t9_skip
    add     r11, r11, #1
t9_skip:
    subs    r10, r10, #1
    bne     t9_loop
    cmp     r11, #20
    bne     t9_fail
    ldr     r0, =fmt_p20
    bl      hprintf
    b       t9_done
t9_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t9_done:

    /* ================================================================ [10] HPKS-NL Eve (20 trials) */
    ldr     r0, =fmt_t10
    bl      hprintf
    mov     r10, #20
    mov     r11, #0
t10_loop:
    bl      prng_next
    orr     r0, r0, #1
    ldr     r3, =t_a_priv
    str     r0, [r3]
    bl      prng_next
    ldr     r3, =t_val
    str     r0, [r3]
    bl      prng_next
    ldr     r3, =t_k
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_a_priv
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_C
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_k
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_R_sc
    str     r0, [r3]
    ldr     r0, =t_R_sc
    ldr     r0, [r0]
    ldr     r1, =t_val
    ldr     r1, [r1]
    bl      hpks_nl_challenge_32    @ e = HFSCX-32(TAG, R, msg)  (TODO #348)
    ldr     r3, =t_e_sc
    str     r0, [r3]
    /* s_fake = prng_next() -- random forgery */
    bl      prng_next
    ldr     r3, =t_s_sc
    str     r0, [r3]
    mov     r0, #3
    ldr     r1, =t_s_sc
    ldr     r1, [r1]
    bl      gf_pow_32
    ldr     r3, =t_gs
    str     r0, [r3]
    ldr     r0, =t_C
    ldr     r0, [r0]
    ldr     r1, =t_e_sc
    ldr     r1, [r1]
    bl      gf_pow_32
    mov     r1, r0
    ldr     r0, =t_gs
    ldr     r0, [r0]
    bl      gf_mul_32
    ldr     r1, =t_R_sc
    ldr     r1, [r1]
    cmp     r0, r1
    beq     t10_skip
    add     r11, r11, #1
t10_skip:
    subs    r10, r10, #1
    bne     t10_loop
    cmp     r11, #20
    bne     t10_fail
    ldr     r0, =fmt_p20
    bl      hprintf
    b       t10_done
t10_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t10_done:

    /* ================================================================ [11] HPKS-Stern-F (3 iter) */
    ldr     r0, =fmt_t11
    bl      hprintf
    mov     r10, #3
    mov     r11, #0
t11_loop:
    @ key: seed and weight-2 error
    bl      prng_next
    ldr     r3, =t_sdf_seed
    str     r0, [r3]
    bl      stern_rand_error_32
    ldr     r3, =t_sdf_e
    str     r0, [r3]
    @ random message
    bl      prng_next
    ldr     r3, =t_sdf_msg
    str     r0, [r3]
    @ syndrome = H·e^T
    ldr     r0, =t_sdf_seed
    ldr     r0, [r0]
    ldr     r1, =t_sdf_e
    ldr     r1, [r1]
    bl      stern_syndrome_32
    ldr     r3, =t_sdf_syn
    str     r0, [r3]
    @ sign
    bl      hpks_stern_f_sign_32
    @ verify
    bl      hpks_stern_f_verify_32
    cmp     r0, #1
    bne     t11_skip
    add     r11, r11, #1
t11_skip:
    subs    r10, r10, #1
    bne     t11_loop
    cmp     r11, #3
    bne     t11_fail
    ldr     r0, =fmt_p3v
    bl      hprintf
    b       t11_done
t11_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t11_done:

    /* ================================================================ [12] HPKE-Stern-F KEM (3 iter) */
    ldr     r0, =fmt_t12
    bl      hprintf
    mov     r10, #3
    mov     r11, #0
t12_loop:
    @ seed
    bl      prng_next
    ldr     r3, =t_sdf_seed
    str     r0, [r3]
    @ encap: K_enc + e_prime stored in t_sdf_K_enc, t_sdf_e_prime
    bl      hpke_stern_f_encap_32
    @ decap: K_dec = hash2(seed, e_prime)
    ldr     r0, =t_sdf_e_prime
    ldr     r0, [r0]
    bl      hpke_stern_f_decap_known_32
    ldr     r3, =t_sdf_K_dec
    str     r0, [r3]
    @ check K_enc == K_dec
    ldr     r0, =t_sdf_K_enc
    ldr     r0, [r0]
    ldr     r1, =t_sdf_K_dec
    ldr     r1, [r1]
    cmp     r0, r1
    bne     t12_skip
    add     r11, r11, #1
t12_skip:
    subs    r10, r10, #1
    bne     t12_loop
    cmp     r11, #3
    bne     t12_fail
    ldr     r0, =fmt_p3k
    bl      hprintf
    b       t12_done
t12_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t12_done:

    /* ================================================================ [13] HPKS-Stern-Ring (3 iter)
       Per trial an accept-control (sign, verify, verify with the ring in the
       other order), then refusals of the same signature: one changed opening
       word and another message; and a signature made with a wrong secret,
       exact: a wrong witness in S passes every b=0 and b=1 round, so it is
       refused iff some round drew b=2, and n/a without one.  Then the pinned
       vector the Arduino and i386 harnesses pin too (TODO #424). */
    ldr     r0, =fmt_t13
    bl      hprintf
    ldr     r0, =t13_cnt
    mov     r1, #0
    str     r1, [r0]
    str     r1, [r0, #4]
    str     r1, [r0, #8]
    str     r1, [r0, #12]
    str     r1, [r0, #16]
    mov     r10, #3
t13_loop:
    ldr     r4, =ring_in
    ldr     r6, =t13_e
    bl      prng_next
    str     r0, [r4]
    bl      stern_rand_error_32
    str     r0, [r6]
    mov     r1, r0
    ldr     r0, [r4]
    bl      stern_syndrome_32
    str     r0, [r4, #4]
    bl      prng_next
    str     r0, [r4, #8]
    bl      stern_rand_error_32
    str     r0, [r6, #4]
    mov     r1, r0
    ldr     r0, [r4, #8]
    bl      stern_syndrome_32
    str     r0, [r4, #12]
    bl      prng_next
    str     r0, [r6, #8]        @ msg
    ldr     r1, =ring_msg
    str     r0, [r1]
    and     r7, r10, #1         @ j
    ldr     r1, =ring_j
    str     r7, [r1]
    ldr     r8, [r6, r7, lsl #2]    @ e_j
    ldr     r1, =ring_e
    str     r8, [r1]
    bl      hpks_stern_ring_sign_32
    mov     r5, r0
    ldr     r0, [r6, #8]
    bl      hpks_stern_ring_verify_32
    and     r5, r5, r0
    bl      t13_swap_ring
    ldr     r0, [r6, #8]
    bl      hpks_stern_ring_verify_32
    and     r5, r5, r0
    bl      t13_swap_ring
    ldr     r1, =t13_cnt
    ldr     r2, [r1]
    add     r2, r2, r5
    str     r2, [r1]
    ldr     r4, =ring_sig       @ one changed opening word
    ldr     r9, [r4, #52]
    eor     r0, r9, #1
    str     r0, [r4, #52]
    ldr     r0, [r6, #8]
    bl      hpks_stern_ring_verify_32
    mov     r5, r0
    str     r9, [r4, #52]
    ldr     r0, [r6, #8]        @ another message
    eor     r0, r0, #1
    bl      hpks_stern_ring_verify_32
    orr     r5, r5, r0
    eor     r5, r5, #1          @ 1 iff both refused
    ldr     r1, =t13_cnt
    ldr     r2, [r1, #4]
    add     r2, r2, r5
    str     r2, [r1, #4]
t13_e2:
    bl      stern_rand_error_32 @ a wrong secret of weight t
    cmp     r0, r8
    beq     t13_e2
    ldr     r1, =ring_e
    str     r0, [r1]
    bl      hpks_stern_ring_sign_32
    ldr     r0, [r6, #8]
    bl      hpks_stern_ring_verify_32
    ldr     r1, =t13_cnt
    cmp     r0, #0
    bne     t13_ws_acc
    ldr     r2, [r1, #8]
    add     r2, r2, #1
    str     r2, [r1, #8]
    b       t13_next
t13_ws_acc:
    ldr     r3, =ring_b         @ verify left the signature's challenges here
    mov     r2, #0
    mov     r12, #0
t13_b2:
    ldr     r0, [r3, r12, lsl #2]
    cmp     r0, #2
    bne     t13_b2_next
    mov     r2, #1
t13_b2_next:
    add     r12, r12, #1
    cmp     r12, #SDF_ROUNDS
    blt     t13_b2
    cmp     r2, #0
    beq     t13_ws_na
    ldr     r2, [r1, #16]
    add     r2, r2, #1
    str     r2, [r1, #16]
    b       t13_next
t13_ws_na:
    ldr     r2, [r1, #12]
    add     r2, r2, #1
    str     r2, [r1, #12]
t13_next:
    subs    r10, r10, #1
    bne     t13_loop
    @ the pinned vector, from lcg_state = 0x52494E47
    ldr     r0, =lcg_state
    ldr     r9, [r0]
    ldr     r1, =0x52494E47
    str     r1, [r0]
    ldr     r4, =ring_in
    ldr     r6, =t13_e
    bl      prng_next
    str     r0, [r4]
    bl      stern_rand_error_32
    str     r0, [r6]
    bl      prng_next
    str     r0, [r4, #8]
    bl      stern_rand_error_32
    str     r0, [r6, #4]
    ldr     r0, [r4]
    ldr     r1, [r6]
    bl      stern_syndrome_32
    str     r0, [r4, #4]
    ldr     r0, [r4, #8]
    ldr     r1, [r6, #4]
    bl      stern_syndrome_32
    str     r0, [r4, #12]
    ldr     r0, [r6, #4]
    ldr     r1, =ring_e
    str     r0, [r1]
    mov     r0, #1
    ldr     r1, =ring_j
    str     r0, [r1]
    ldr     r0, =0x4D534721
    ldr     r1, =ring_msg
    str     r0, [r1]
    bl      hpks_stern_ring_sign_32
    mov     r5, r0
    ldr     r4, =ring_sig
    ldr     r0, [r4]
    ldr     r1, =0x4FB8B39F
    cmp     r0, r1
    beq     t13_kat_d
    mov     r5, #0
t13_kat_d:
    mov     r0, #0
    mov     r12, #0
t13_fold:
    ldr     r1, [r4, r12, lsl #2]
    eor     r0, r0, r1
    add     r12, r12, #1
    cmp     r12, #37
    blt     t13_fold
    ldr     r1, =0x2E765CEF
    cmp     r0, r1
    beq     t13_kat_f
    mov     r5, #0
t13_kat_f:
    ldr     r0, =0x4D534721
    bl      hpks_stern_ring_verify_32
    and     r5, r5, r0
    ldr     r0, =lcg_state
    str     r9, [r0]
    ldr     r4, =t13_cnt
    ldr     r0, =fmt_t13a
    ldr     r1, [r4]
    ldr     r2, [r4, #4]
    bl      hprintf
    ldr     r0, =fmt_t13b
    ldr     r1, [r4, #8]
    ldr     r2, [r4, #12]
    ldr     r3, [r4, #16]
    bl      hprintf
    ldr     r0, [r4]
    cmp     r0, #3
    bne     t13_fail
    ldr     r0, [r4, #4]
    cmp     r0, #3
    bne     t13_fail
    ldr     r0, [r4, #16]
    cmp     r0, #0
    bne     t13_fail
    cmp     r5, #1
    bne     t13_fail
    ldr     r0, =fmt_t13ok
    bl      hprintf
    b       t13_done
t13_fail:
    ldr     r0, =fmt_t13bad
    bl      hprintf
t13_done:
    b       t13_after
    .ltorg
t13_after:

    /* ================================================================ [14] ZKP-NL (3 iter) */
    ldr     r0, =fmt_t14
    bl      hprintf
    mov     r10, #3
    mov     r11, #0
t14_loop:
    bl      prng_next
    and     r4, r0, #0xFF       @ A
    bl      prng_next
    and     r5, r0, #0xFF       @ B
    bl      prng_next
    and     r6, r0, #0xFF       @ msg
    mov     r0, r4
    mov     r1, r5
    bl      nl_fscx_v1
    and     r7, r0, #0xFF       @ y
    mov     r0, r4
    mov     r1, r5
    mov     r2, r7
    mov     r3, r6
    bl      zkp_nl_prove_8
    mov     r0, r5
    mov     r1, r7
    mov     r2, r6
    bl      zkp_nl_verify_8
    cmp     r0, #1
    bne     t14_skip
    add     r11, r11, #1
t14_skip:
    subs    r10, r10, #1
    bne     t14_loop
    cmp     r11, #3
    bne     t14_fail
    ldr     r0, =fmt_p3z
    bl      hprintf
    b       t14_done
t14_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t14_done:

    /* ================================================================ [15] FPE (3 trials) */
    ldr     r0, =fmt_t15
    bl      hprintf
    mov     r10, #3             @ iter count
    mov     r11, #0             @ pass count
t15_loop:
    @ plain = prng_next()
    bl      prng_next
    mov     r4, r0              @ plain
    @ B = hfscx_32(hfscx_32(0xABCD1234) ^ 0x42)
    ldr     r0, =0xABCD1234
    bl      hfscx_32
    eor     r0, r0, #0x42
    bl      hfscx_32
    mov     r5, r0              @ B
    @ ct = nl_fscx_revolve_v2(plain, B, I_VALUE)
    mov     r0, r4
    mov     r1, r5
    mov     r2, #I_VALUE
    bl      nl_fscx_revolve_v2
    mov     r6, r0              @ ct
    @ rec = nl_fscx_revolve_v2_inv(ct, B, I_VALUE)
    mov     r0, r6
    mov     r1, r5
    mov     r2, #I_VALUE
    bl      nl_fscx_revolve_v2_inv
    cmp     r0, r4
    bne     t15_skip
    add     r11, r11, #1
t15_skip:
    subs    r10, r10, #1
    bne     t15_loop
    cmp     r11, #3
    bne     t15_fail
    ldr     r0, =fmt_p3f
    bl      hprintf
    b       t15_done
t15_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t15_done:

    /* ================================================================ [16] Tweakable (3 trials) */
    ldr     r0, =fmt_t16
    bl      hprintf
    mov     r10, #3
    mov     r11, #0
t16_loop:
    bl      prng_next
    mov     r4, r0              @ block
    @ B = hfscx_32(hfscx_32(0x12345678 ^ 7) ^ 3)
    ldr     r0, =0x12345678
    eor     r0, r0, #7
    bl      hfscx_32
    eor     r0, r0, #3
    bl      hfscx_32
    mov     r5, r0              @ B
    mov     r0, r4
    mov     r1, r5
    mov     r2, #I_VALUE
    bl      nl_fscx_revolve_v2
    mov     r6, r0
    mov     r0, r6
    mov     r1, r5
    mov     r2, #I_VALUE
    bl      nl_fscx_revolve_v2_inv
    cmp     r0, r4
    bne     t16_skip
    add     r11, r11, #1
t16_skip:
    subs    r10, r10, #1
    bne     t16_loop
    cmp     r11, #3
    bne     t16_fail
    ldr     r0, =fmt_p3f
    bl      hprintf
    b       t16_done
t16_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t16_done:

    /* ================================================================ [17] Accumulator (1 trial) */
    ldr     r0, =fmt_t17
    bl      hprintf
    @ leaf0 = hfscx_32(0xAAAAAAAA)
    ldr     r0, =0xAAAAAAAA
    bl      hfscx_32
    mov     r4, r0
    @ leaf1 = hfscx_32(0xBBBBBBBB)
    ldr     r0, =0xBBBBBBBB
    bl      hfscx_32
    mov     r5, r0
    @ leaf2 = hfscx_32(0xCCCCCCCC)
    ldr     r0, =0xCCCCCCCC
    bl      hfscx_32
    mov     r6, r0
    @ leaf3 = hfscx_32(0xDDDDDDDD)
    ldr     r0, =0xDDDDDDDD
    bl      hfscx_32
    mov     r7, r0
    @ n01 = hfscx_32(hfscx_32(0x01000000^leaf0) ^ leaf1)
    ldr     r0, =0x01000000
    eor     r0, r0, r4
    bl      hfscx_32
    eor     r0, r0, r5
    bl      hfscx_32
    mov     r8, r0              @ n01
    @ n23 = hfscx_32(hfscx_32(0x01000000^leaf2) ^ leaf3)
    ldr     r0, =0x01000000
    eor     r0, r0, r6
    bl      hfscx_32
    eor     r0, r0, r7
    bl      hfscx_32
    mov     r9, r0              @ n23
    @ root = hfscx_32(hfscx_32(0x01000000^n01) ^ n23)
    ldr     r0, =0x01000000
    eor     r0, r0, r8
    bl      hfscx_32
    eor     r0, r0, r9
    bl      hfscx_32
    mov     r10, r0             @ root
    @ proof for index 2: recompute node(leaf2,leaf3) then node(n01, that)
    ldr     r0, =0x01000000
    eor     r0, r0, r6
    bl      hfscx_32
    eor     r0, r0, r7
    bl      hfscx_32
    mov     r11, r0             @ cur = n23
    ldr     r0, =0x01000000
    eor     r0, r0, r8
    bl      hfscx_32
    eor     r0, r0, r11
    bl      hfscx_32            @ reconstructed root
    cmp     r0, r10
    bne     t17_fail
    ldr     r0, =fmt_p1a
    bl      hprintf
    b       t17_done
t17_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t17_done:

    /* ================================================================ [18] v2_weak_key_reject (1 trial) */
    ldr     r0, =fmt_t18
    bl      hprintf
    ldr     r0, =0x5A5A5A5A     @ accept-control: ordinary key, arc 30
    bl      nl_v2_key_is_valid
    cmp     r0, #1
    bne     t18_fail
    ldr     r0, =0xB8C5D000     @ accept-control: arc(delta) = 9, just above n/4 (TODO #354)
    bl      nl_v2_key_is_valid
    cmp     r0, #1
    bne     t18_fail
    ldr     r0, =0x00020000     @ 2^17: delta(K)=0 at n=32 (TODO #169)
    bl      nl_v2_key_is_valid
    cmp     r0, #0
    bne     t18_fail
    movs    r0, #1              @ B = 1: delta = 2^8, arc 1 (TODO #354)
    bl      nl_v2_key_is_valid
    cmp     r0, #0
    bne     t18_fail
    ldr     r0, =0x5CF46C00     @ arc(delta) = 8 = n/4: refused (TODO #354)
    bl      nl_v2_key_is_valid
    cmp     r0, #0
    bne     t18_fail
    ldr     r0, =fmt_p1w
    bl      hprintf
    b       t18_done
t18_fail:
    ldr     r0, =fmt_fail
    bl      hprintf
t18_done:

    /* ---- TODO #234: aggregate exit status -------------------------- */
    ldr     r0, =g_failures
    ldr     r4, [r0]
    cmp     r4, #0
    beq     tests_gate_ok
    ldr     r0, =fmt_gate_fail
    mov     r1, r4
    bl      printf              @ GATE-EXEMPT: this line carries the marker
    mov     r0, #1
    bl      exit
tests_gate_ok:
    ldr     r0, =fmt_gate_ok
    bl      printf              @ GATE-EXEMPT: this line carries the marker
    mov     r0, #0
    bl      exit

    .ltorg

/* ================================================================== */
/* ZKP-NL  (NL-FSCX ZKBoo; n=8, R=4) — concept demo                   */
/* ================================================================== */

/* zkp_nl_prg_bit_8: r0=tape, r1=gate -> r0 = hfscx_32(tape^gate)&1   */
    .thumb_func
zkp_nl_prg_bit_8:
    push    {lr}
    eor     r0, r0, r1
    bl      hfscx_32
    and     r0, r0, #1
    pop     {pc}
    .ltorg

/* zkp_nl_commit_8: r0=tape, r1=share, r2=out_share, r3=gv_ptr(7 B)   */
/* h=hfscx_32(tape^share^out_share); for i in 0..6 h=hfscx_32(h^gv[i])*/
    .thumb_func
zkp_nl_commit_8:
    push    {r4, r5, r6, lr}
    mov     r6, r3
    eor     r0, r0, r1
    eor     r0, r0, r2
    bl      hfscx_32
    mov     r5, r0
    mov     r4, #7
.zkc8_loop:
    ldrb    r0, [r6], #1
    eor     r0, r0, r5
    bl      hfscx_32
    mov     r5, r0
    subs    r4, r4, #1
    bne     .zkc8_loop
    mov     r0, r5
    pop     {r4, r5, r6, pc}
    .ltorg

/* zkp_nl_eval_8: r0 = gv base ptr (3 rows of 7 bytes).               */
/* Inputs from BSS: zkp_ev_sh[3], zkp_ev_tp[3], zkp_ev_B.             */
/* Outputs: zkp_ev_out[3], and gv[p][i] bit views at gv+p*7+i.       */
    .thumb_func
zkp_nl_eval_8:
    push    {r4-r11, lr}
    mov     r9, r0                  @ r9 = gv base ptr
    @ zero ci[p] and ss[p]
    ldr     r0, =zkp_ev_ci
    movs    r1, #0
    str     r1, [r0]
    str     r1, [r0, #4]
    str     r1, [r0, #8]
    ldr     r0, =zkp_ev_ss
    str     r1, [r0]
    str     r1, [r0, #4]
    str     r1, [r0, #8]
    mov     r8, #0                  @ r8 = bit index i
.zke8_bit:
    @ ── compute ri[p] = prg_bit(tp[p], i) for p=0..2 ──
    ldr     r6, =zkp_ev_tp
    ldr     r7, =zkp_ev_ri
    movs    r4, #0                  @ p
.zke8_ri:
    ldr     r0, [r6, r4, lsl #2]
    mov     r1, r8
    bl      zkp_nl_prg_bit_8
    str     r0, [r7, r4, lsl #2]
    adds    r4, r4, #1
    cmp     r4, #3
    bne     .zke8_ri
    @ Bi = (B>>i)&1
    ldr     r0, =zkp_ev_B
    ldr     r0, [r0]
    lsr     r0, r0, r8
    and     r10, r0, #1            @ r10 = Bi
    @ ── sum bit: sb[p] = ((sh[p]>>i)&1) ^ Bi ^ ci[p]; ss[p] |= sb<<i ──
    ldr     r6, =zkp_ev_sh
    ldr     r7, =zkp_ev_ci
    ldr     r11, =zkp_ev_ss
    movs    r4, #0
.zke8_sum:
    ldr     r0, [r6, r4, lsl #2]
    lsr     r0, r0, r8
    and     r0, r0, #1            @ ai
    ldr     r1, [r7, r4, lsl #2]  @ ci[p]
    eor     r0, r0, r1
    eor     r0, r0, r10           @ ^ Bi
    lsl     r0, r0, r8            @ sb << i
    ldr     r1, [r11, r4, lsl #2]
    orr     r1, r1, r0
    str     r1, [r11, r4, lsl #2]
    adds    r4, r4, #1
    cmp     r4, #3
    bne     .zke8_sum
    @ ── gate (only for i < 7) ──
    cmp     r8, #7
    beq     .zke8_after
    movs    r4, #0                 @ p
.zke8_gate:
    @ ai[p], ci[p], ri[p]
    ldr     r6, =zkp_ev_sh
    ldr     r0, [r6, r4, lsl #2]
    lsr     r0, r0, r8
    and     r5, r0, #1            @ r5 = ai[p]
    ldr     r6, =zkp_ev_ci
    ldr     r6, [r6, r4, lsl #2]  @ r6 = ci[p]
    ldr     r7, =zkp_ev_ri
    ldr     r7, [r7, r4, lsl #2]  @ r7 = ri[p]
    @ p1 = (p+1)%3
    adds    r0, r4, #1
    cmp     r0, #3
    it      eq
    moveq   r0, #0                @ r0 = p1
    @ ai[p1]
    ldr     r1, =zkp_ev_sh
    ldr     r1, [r1, r0, lsl #2]
    lsr     r1, r1, r8
    and     r1, r1, #1           @ r1 = ai[p1]
    @ ci[p1]
    ldr     r2, =zkp_ev_ci
    ldr     r2, [r2, r0, lsl #2]  @ r2 = ci[p1]
    @ ri[p1]
    ldr     r3, =zkp_ev_ri
    ldr     r3, [r3, r0, lsl #2]  @ r3 = ri[p1]
    @ ao = (ai&ci) ^ (ai&ci1) ^ (ai1&ci) ^ ri ^ ri1
    and     r11, r5, r6          @ ai&ci
    and     r12, r5, r2          @ ai&ci1
    eor     r11, r11, r12
    and     r12, r1, r6          @ ai1&ci
    eor     r11, r11, r12
    eor     r11, r11, r7         @ ^ ri
    eor     r11, r11, r3         @ ^ ri1  => r11 = ao[p]
    @ save ao[p]
    ldr     r0, =zkp_ev_ao
    str     r11, [r0, r4, lsl #2]
    @ gv[p][i] = ai | (ci<<1) | (ao<<2)
    lsl     r12, r6, #1
    orr     r12, r12, r5
    lsl     r0, r11, #2
    orr     r12, r12, r0
    @ store gv[p][i] at r9 + p*7 + i
    add     r0, r9, r8
    add     r0, r0, r4
    add     r0, r0, r4, lsl #1   @ + p*2
    add     r0, r0, r4, lsl #2   @ + p*4  => p*7 total
    strb    r12, [r0]
    adds    r4, r4, #1
    cmp     r4, #3
    bne     .zke8_gate
    @ second pass: update all carries using saved ao[p] and OLD ci[p]
    movs    r4, #0
.zke8_carry:
    ldr     r6, =zkp_ev_sh
    ldr     r0, [r6, r4, lsl #2]
    lsr     r0, r0, r8
    and     r5, r0, #1           @ ai[p]
    ldr     r6, =zkp_ev_ci
    ldr     r6, [r6, r4, lsl #2]  @ ci[p] (old)
    ldr     r0, =zkp_ev_ao
    ldr     r11, [r0, r4, lsl #2] @ ao[p]
    and     r0, r10, r5          @ Bi&ai
    eor     r0, r0, r11          @ ^ ao
    and     r1, r10, r6          @ Bi&ci
    eor     r0, r0, r1
    ldr     r1, =zkp_ev_ci
    str     r0, [r1, r4, lsl #2]
    adds    r4, r4, #1
    cmp     r4, #3
    bne     .zke8_carry
.zke8_after:
    adds    r8, r8, #1
    cmp     r8, #8
    bne     .zke8_bit
    @ ── linear combine: out[p] = lin(sh[p]) (^Bc if p==0) ^ ROL(ss[p],2), all &0xFF ──
    @ Bc = (B ^ ROL8(B,1) ^ ROR8(B,1)) & 0xFF
    ldr     r0, =zkp_ev_B
    ldr     r0, [r0]
    and     r0, r0, #0xFF
    mov     r2, r0
    lsl     r1, r0, #1
    lsr     r3, r0, #7
    orr     r1, r1, r3
    and     r1, r1, #0xFF        @ ROL8(B,1)
    eor     r2, r2, r1
    ldr     r0, =zkp_ev_B
    ldr     r0, [r0]
    and     r0, r0, #0xFF
    lsr     r1, r0, #1
    lsl     r3, r0, #7
    orr     r1, r1, r3
    and     r1, r1, #0xFF        @ ROR8(B,1)
    eor     r2, r2, r1
    and     r10, r2, #0xFF       @ r10 = Bc
    movs    r4, #0                @ p
.zke8_out:
    ldr     r6, =zkp_ev_sh
    ldr     r0, [r6, r4, lsl #2]
    and     r0, r0, #0xFF        @ sh
    mov     r5, r0
    @ lin = sh ^ ROL8(sh,1) ^ ROR8(sh,1)
    lsl     r1, r5, #1
    lsr     r2, r5, #7
    orr     r1, r1, r2
    and     r1, r1, #0xFF
    eor     r5, r5, r1           @ ^ROL8
    ldr     r6, =zkp_ev_sh
    ldr     r0, [r6, r4, lsl #2]
    and     r0, r0, #0xFF
    lsr     r1, r0, #1
    lsl     r2, r0, #7
    orr     r1, r1, r2
    and     r1, r1, #0xFF
    eor     r5, r5, r1           @ r5 = lin (&0xFF later)
    and     r5, r5, #0xFF
    @ if p==0: lin ^= Bc
    cmp     r4, #0
    bne     .zke8_norot
    eor     r5, r5, r10
.zke8_norot:
    @ rot = ROL8(ss[p],2) & 0xFF
    ldr     r6, =zkp_ev_ss
    ldr     r0, [r6, r4, lsl #2]
    and     r0, r0, #0xFF
    lsl     r1, r0, #2
    lsr     r2, r0, #6
    orr     r1, r1, r2
    and     r1, r1, #0xFF        @ rot
    eor     r5, r5, r1
    and     r5, r5, #0xFF
    ldr     r6, =zkp_ev_out
    str     r5, [r6, r4, lsl #2]
    adds    r4, r4, #1
    cmp     r4, #3
    bne     .zke8_out
    pop     {r4-r11, pc}
    .ltorg

/* zkp_nl_prove_8: r0=A, r1=B, r2=y, r3=msg                           */
    .thumb_func
zkp_nl_prove_8:
    push    {r4-r11, lr}
    sub     sp, sp, #16
    str     r0, [sp, #0]          @ A
    str     r1, [sp, #4]          @ B
    str     r2, [sp, #8]          @ y
    str     r3, [sp, #12]         @ msg
    mov     r4, #0                @ j = round index
.zkp_pr_round:
    @ s0=prng&0xFF, s1=prng&0xFF, s2=(A^s0^s1)&0xFF
    bl      prng_next
    and     r5, r0, #0xFF         @ s0
    bl      prng_next
    and     r6, r0, #0xFF         @ s1
    ldr     r0, [sp, #0]
    eor     r7, r0, r5
    eor     r7, r7, r6
    and     r7, r7, #0xFF         @ s2
    @ store shares into zkp_all_sh[j*3]
    ldr     r0, =zkp_all_sh
    add     r0, r0, r4, lsl #4    @ j*3 words = j*12 ; use j*16? need j*12
    @ j*12 = j*8 + j*4
    ldr     r0, =zkp_all_sh
    add     r1, r4, r4, lsl #1    @ r1 = j*3
    add     r0, r0, r1, lsl #2    @ + (j*3)*4
    str     r5, [r0]
    str     r6, [r0, #4]
    str     r7, [r0, #8]
    @ also into eval input zkp_ev_sh
    ldr     r1, =zkp_ev_sh
    str     r5, [r1]
    str     r6, [r1, #4]
    str     r7, [r1, #8]
    @ tapes t0,t1,t2 = prng (full 32-bit)
    bl      prng_next
    mov     r5, r0
    bl      prng_next
    mov     r6, r0
    bl      prng_next
    mov     r7, r0
    ldr     r0, =zkp_all_tp
    add     r1, r4, r4, lsl #1
    add     r0, r0, r1, lsl #2
    str     r5, [r0]
    str     r6, [r0, #4]
    str     r7, [r0, #8]
    ldr     r1, =zkp_ev_tp
    str     r5, [r1]
    str     r6, [r1, #4]
    str     r7, [r1, #8]
    @ B (low 8) into zkp_ev_B
    ldr     r0, [sp, #4]
    and     r0, r0, #0xFF
    ldr     r1, =zkp_ev_B
    str     r0, [r1]
    @ gv base for this round = zkp_all_gv + j*21
    ldr     r0, =zkp_all_gv
    add     r1, r4, r4, lsl #1    @ j*3
    add     r1, r1, r1, lsl #1    @ *3 -> j*9 ; need j*21 = j*3*7
    @ recompute properly: j*21
    mov     r1, #21
    mul     r1, r4, r1
    add     r0, r0, r1
    bl      zkp_nl_eval_8
    @ copy out[3] to zkp_all_out[j*3]
    ldr     r0, =zkp_ev_out
    ldr     r5, [r0]
    ldr     r6, [r0, #4]
    ldr     r7, [r0, #8]
    ldr     r0, =zkp_all_out
    add     r1, r4, r4, lsl #1
    add     r0, r0, r1, lsl #2
    str     r5, [r0]
    str     r6, [r0, #4]
    str     r7, [r0, #8]
    @ commitments coms[j][p] = commit(tp[p], sh[p], out[p], gv+p*7)
    mov     r8, #0                @ p
.zkp_pr_com:
    @ tape
    ldr     r0, =zkp_all_tp
    add     r1, r4, r4, lsl #1
    add     r1, r1, r8
    ldr     r0, [r0, r1, lsl #2]
    @ share
    ldr     r2, =zkp_all_sh
    ldr     r1, [r2, r1, lsl #2]
    mov     r9, r1                @ save share index? recompute
    @ recompute index = j*3+p
    add     r1, r4, r4, lsl #1
    add     r1, r1, r8
    ldr     r2, =zkp_all_sh
    ldr     r1, [r2, r1, lsl #2]  @ r1 = share
    @ out
    add     r2, r4, r4, lsl #1
    add     r2, r2, r8
    ldr     r3, =zkp_all_out
    ldr     r2, [r3, r2, lsl #2]  @ r2 = out_share
    @ gv ptr = zkp_all_gv + j*21 + p*7
    ldr     r3, =zkp_all_gv
    mov     r9, #21
    mul     r9, r4, r9
    add     r3, r3, r9
    mov     r9, #7
    mul     r9, r8, r9
    add     r3, r3, r9
    bl      zkp_nl_commit_8       @ r0 = commitment
    @ store coms[j*3+p]
    add     r1, r4, r4, lsl #1
    add     r1, r1, r8
    ldr     r2, =zkp_coms
    str     r0, [r2, r1, lsl #2]
    adds    r8, r8, #1
    cmp     r8, #3
    bne     .zkp_pr_com
    adds    r4, r4, #1
    cmp     r4, #4
    bne     .zkp_pr_round
    @ ── Fiat-Shamir challenge ──
    @ h = hfscx_32(msg ^ B ^ y)
    ldr     r0, [sp, #12]
    ldr     r1, [sp, #4]
    eor     r0, r0, r1
    ldr     r1, [sp, #8]
    eor     r0, r0, r1
    bl      hfscx_32
    mov     r5, r0                @ r5 = h
    @ for all 12 coms: h = hfscx_32(h ^ coms)
    movs    r4, #0
.zkp_pr_h1:
    ldr     r0, =zkp_coms
    ldr     r0, [r0, r4, lsl #2]
    eor     r0, r0, r5
    bl      hfscx_32
    mov     r5, r0
    adds    r4, r4, #1
    cmp     r4, #12
    bne     .zkp_pr_h1
    @ for j: h = hfscx_32(h ^ j); e[j] = h % 3
    movs    r4, #0
.zkp_pr_e:
    mov     r0, r4
    eor     r0, r0, r5
    bl      hfscx_32
    mov     r5, r0
    @ e = h % 3
    mov     r1, #3
    udiv    r2, r5, r1
    mul     r2, r2, r1
    sub     r2, r5, r2           @ r2 = h%3
    ldr     r0, =zkp_e
    strb    r2, [r0, r4]
    adds    r4, r4, #1
    cmp     r4, #4
    bne     .zkp_pr_e
    @ ── store revealed shares for verify ──
    movs    r4, #0
.zkp_pr_rev:
    ldr     r0, =zkp_e
    ldrb    r6, [r0, r4]         @ e
    add     r7, r6, #1
    cmp     r7, #3
    it      ge
    subge   r7, r7, #3           @ p1 = (e+1)%3
    add     r8, r6, #2
    cmp     r8, #3
    it      ge
    subge   r8, r8, #3           @ p2 = (e+2)%3
    @ sh1/tp1/out1 = all_*[j*3+p1]; gv1 copy
    @ index1 = j*3+p1
    add     r0, r4, r4, lsl #1
    add     r9, r0, r7           @ r9 = j*3+p1
    add     r10, r0, r8          @ r10 = j*3+p2
    @ sh1
    ldr     r0, =zkp_all_sh
    ldr     r1, [r0, r9, lsl #2]
    ldr     r0, =zkp_sh1
    str     r1, [r0, r4, lsl #2]
    @ tp1
    ldr     r0, =zkp_all_tp
    ldr     r1, [r0, r9, lsl #2]
    ldr     r0, =zkp_tp1
    str     r1, [r0, r4, lsl #2]
    @ out1
    ldr     r0, =zkp_all_out
    ldr     r1, [r0, r9, lsl #2]
    ldr     r0, =zkp_out1
    str     r1, [r0, r4, lsl #2]
    @ sh2
    ldr     r0, =zkp_all_sh
    ldr     r1, [r0, r10, lsl #2]
    ldr     r0, =zkp_sh2
    str     r1, [r0, r4, lsl #2]
    @ tp2
    ldr     r0, =zkp_all_tp
    ldr     r1, [r0, r10, lsl #2]
    ldr     r0, =zkp_tp2
    str     r1, [r0, r4, lsl #2]
    @ out2
    ldr     r0, =zkp_all_out
    ldr     r1, [r0, r10, lsl #2]
    ldr     r0, =zkp_out2
    str     r1, [r0, r4, lsl #2]
    @ copy gv rows (7 bytes each)
    @ src1 = all_gv + (j*3+p1)*7 ; dst1 = gv1 + j*7
    mov     r0, #7
    mul     r11, r9, r0
    ldr     r1, =zkp_all_gv
    add     r11, r11, r1         @ r11 = src1
    mov     r0, #7
    mul     r12, r4, r0
    ldr     r1, =zkp_gv1
    add     r12, r12, r1         @ r12 = dst1
    mov     r0, #0
.zkp_pr_gv1:
    ldrb    r1, [r11, r0]
    strb    r1, [r12, r0]
    adds    r0, r0, #1
    cmp     r0, #7
    bne     .zkp_pr_gv1
    @ src2 = all_gv + (j*3+p2)*7 ; dst2 = gv2 + j*7
    mov     r0, #7
    mul     r11, r10, r0
    ldr     r1, =zkp_all_gv
    add     r11, r11, r1
    mov     r0, #7
    mul     r12, r4, r0
    ldr     r1, =zkp_gv2
    add     r12, r12, r1
    mov     r0, #0
.zkp_pr_gv2:
    ldrb    r1, [r11, r0]
    strb    r1, [r12, r0]
    adds    r0, r0, #1
    cmp     r0, #7
    bne     .zkp_pr_gv2
    adds    r4, r4, #1
    cmp     r4, #4
    bne     .zkp_pr_rev
    add     sp, sp, #16
    pop     {r4-r11, pc}
    .ltorg

/* zkp_nl_verify_8: r0=B, r1=y, r2=msg -> r0 = 1 accept / 0 reject    */
    .thumb_func
zkp_nl_verify_8:
    push    {r4-r11, lr}
    sub     sp, sp, #16
    str     r0, [sp, #0]          @ B
    str     r1, [sp, #4]          @ y
    str     r2, [sp, #8]          @ msg
    @ recompute challenge and check e[j]
    ldr     r0, [sp, #8]
    ldr     r1, [sp, #0]
    eor     r0, r0, r1
    ldr     r1, [sp, #4]
    eor     r0, r0, r1
    bl      hfscx_32
    mov     r5, r0
    movs    r4, #0
.zkp_v_h1:
    ldr     r0, =zkp_coms
    ldr     r0, [r0, r4, lsl #2]
    eor     r0, r0, r5
    bl      hfscx_32
    mov     r5, r0
    adds    r4, r4, #1
    cmp     r4, #12
    bne     .zkp_v_h1
    movs    r4, #0
.zkp_v_e:
    mov     r0, r4
    eor     r0, r0, r5
    bl      hfscx_32
    mov     r5, r0
    mov     r1, #3
    udiv    r2, r5, r1
    mul     r2, r2, r1
    sub     r2, r5, r2           @ h%3
    ldr     r0, =zkp_e
    ldrb    r0, [r0, r4]
    cmp     r0, r2
    bne     .zkp_v_reject
    adds    r4, r4, #1
    cmp     r4, #4
    bne     .zkp_v_e
    @ ── per-round commitment + gate consistency ──
    movs    r4, #0                @ j
.zkp_v_round:
    @ check commit(tp1,sh1,out1,gv1) == coms[j*3+p1]
    ldr     r0, =zkp_e
    ldrb    r6, [r0, r4]         @ e
    add     r7, r6, #1
    cmp     r7, #3
    it      ge
    subge   r7, r7, #3           @ p1
    add     r8, r6, #2
    cmp     r8, #3
    it      ge
    subge   r8, r8, #3           @ p2
    @ commit1
    ldr     r0, =zkp_tp1
    ldr     r0, [r0, r4, lsl #2]
    ldr     r1, =zkp_sh1
    ldr     r1, [r1, r4, lsl #2]
    ldr     r2, =zkp_out1
    ldr     r2, [r2, r4, lsl #2]
    mov     r3, #7
    mul     r3, r4, r3
    ldr     r9, =zkp_gv1
    add     r3, r3, r9
    bl      zkp_nl_commit_8
    @ compare to coms[j*3+p1]
    add     r1, r4, r4, lsl #1
    add     r1, r1, r7
    ldr     r2, =zkp_coms
    ldr     r1, [r2, r1, lsl #2]
    cmp     r0, r1
    bne     .zkp_v_reject
    @ commit2
    ldr     r0, =zkp_tp2
    ldr     r0, [r0, r4, lsl #2]
    ldr     r1, =zkp_sh2
    ldr     r1, [r1, r4, lsl #2]
    ldr     r2, =zkp_out2
    ldr     r2, [r2, r4, lsl #2]
    mov     r3, #7
    mul     r3, r4, r3
    ldr     r9, =zkp_gv2
    add     r3, r3, r9
    bl      zkp_nl_commit_8
    add     r1, r4, r4, lsl #1
    add     r1, r1, r8
    ldr     r2, =zkp_coms
    ldr     r1, [r2, r1, lsl #2]
    cmp     r0, r1
    bne     .zkp_v_reject
    @ ── gate consistency between the two revealed parties ──
    @ c1=0, c2=0; for i=0..6:
    mov     r10, #0               @ c1
    mov     r11, #0               @ c2
    mov     r8, #0                @ i
.zkp_v_gate:
    @ Bi = (B>>i)&1
    ldr     r0, [sp, #0]
    lsr     r0, r0, r8
    and     r12, r0, #1          @ r12 = Bi
    @ a1 = (sh1>>i)&1
    ldr     r0, =zkp_sh1
    ldr     r0, [r0, r4, lsl #2]
    lsr     r0, r0, r8
    and     r5, r0, #1           @ r5 = a1
    @ a2
    ldr     r0, =zkp_sh2
    ldr     r0, [r0, r4, lsl #2]
    lsr     r0, r0, r8
    and     r6, r0, #1           @ r6 = a2
    @ r1 = prg_bit(tp1, i)
    ldr     r0, =zkp_tp1
    ldr     r0, [r0, r4, lsl #2]
    mov     r1, r8
    bl      zkp_nl_prg_bit_8
    mov     r7, r0               @ r7 = r1 (prg)
    @ r2prg = prg_bit(tp2, i)
    ldr     r0, =zkp_tp2
    ldr     r0, [r0, r4, lsl #2]
    mov     r1, r8
    bl      zkp_nl_prg_bit_8
    mov     r9, r0               @ r9 = r2 (prg)
    @ exp_ao1 = (a1&c1)^(a1&c2)^(a2&c1)^r1^r2
    and     r0, r5, r10          @ a1&c1
    and     r1, r5, r11          @ a1&c2
    eor     r0, r0, r1
    and     r1, r6, r10          @ a2&c1
    eor     r0, r0, r1
    eor     r0, r0, r7
    eor     r0, r0, r9           @ r0 = exp_ao1
    @ check ((gv1[i]>>2)&1) == exp_ao1
    mov     r1, #7
    mul     r1, r4, r1
    ldr     r2, =zkp_gv1
    add     r1, r1, r2
    ldrb    r1, [r1, r8]
    lsr     r1, r1, #2
    and     r1, r1, #1
    cmp     r1, r0
    bne     .zkp_v_reject
    @ c1 = (Bi&a1) ^ exp_ao1 ^ (Bi&c1)
    and     r1, r12, r5
    eor     r1, r1, r0           @ exp_ao1 in r0
    and     r2, r12, r10
    eor     r1, r1, r2
    mov     r10, r1              @ new c1
    @ ao2 = (gv2[i]>>2)&1
    mov     r1, #7
    mul     r1, r4, r1
    ldr     r2, =zkp_gv2
    add     r1, r1, r2
    ldrb    r1, [r1, r8]
    lsr     r1, r1, #2
    and     r1, r1, #1           @ ao2
    @ c2 = (Bi&a2) ^ ao2 ^ (Bi&c2)
    and     r0, r12, r6
    eor     r0, r0, r1
    and     r2, r12, r11
    eor     r0, r0, r2
    mov     r11, r0              @ new c2
    adds    r8, r8, #1
    cmp     r8, #7
    bne     .zkp_v_gate
    adds    r4, r4, #1
    cmp     r4, #4
    bne     .zkp_v_round
    movs    r0, #1
    b       .zkp_v_done
.zkp_v_reject:
    movs    r0, #0
.zkp_v_done:
    add     sp, sp, #16
    pop     {r4-r11, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* hprintf: printf that counts the "[FAIL]" markers passing through it. */
/* r0 = format string (varargs untouched in r1-r3 / on the stack).      */
/* TODO #234 -- the assembly analogue of #233's `#define printf hprintf`*/
/* in C: intercepting the one output path means a test added later is   */
/* gated without anyone remembering to register it.                     */
/* ------------------------------------------------------------------ */
    .thumb_func
hprintf:
    push    {r0-r3, r4, lr}     @ 6 words keeps sp 8-byte aligned
    ldr     r1, =str_fail_marker
    bl      strstr              @ r0 already holds the haystack
    cmp     r0, #0
    beq     hprintf_emit
    ldr     r0, =g_failures
    ldr     r1, [r0]
    add     r1, r1, #1
    str     r1, [r0]
hprintf_emit:
    pop     {r0-r3, r4, lr}
    b       printf              @ GATE-EXEMPT: tail call to the real printf
    .ltorg

/* ------------------------------------------------------------------ */
/* prng_next: r0=new state; clobbers r1,r2                            */
/* ------------------------------------------------------------------ */
    .thumb_func
prng_next:
    ldr     r1, =lcg_state
    ldr     r0, [r1]
    ldr     r2, =lcg_mul
    ldr     r2, [r2]
    mul     r0, r0, r2
    ldr     r2, =lcg_add
    ldr     r2, [r2]
    add     r0, r0, r2
    str     r0, [r1]
    bx      lr
    .ltorg

/* ------------------------------------------------------------------ */
/* gf_mul_32: r0=a, r1=b -> r0=a*b in GF(2^32)*                      */
/* ------------------------------------------------------------------ */
    .thumb_func
gf_mul_32:
    push    {r4-r8, lr}
    mov     r4, #0
    mov     r5, r0
    mov     r6, r1
    ldr     r7, =0x00400007
    mov     r8, #32
gfm_loop:
    tst     r6, #1
    it      ne
    eorne   r4, r4, r5
    lsls    r5, r5, #1
    it      cs
    eorcs   r5, r5, r7
    lsr     r6, r6, #1
    subs    r8, r8, #1
    bne     gfm_loop
    mov     r0, r4
    pop     {r4-r8, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* gf_pow_32: r0=base, r1=exp -> r0=base^exp                          */
/* ------------------------------------------------------------------ */
    .thumb_func
gf_pow_32:
    push    {r4-r6, lr}
    mov     r4, #1
    mov     r5, r0
    mov     r6, r1
gfp_loop:
    cbz     r6, gfp_done
    tst     r6, #1
    beq     gfp_skip
    mov     r0, r4
    mov     r1, r5
    bl      gf_mul_32
    mov     r4, r0
gfp_skip:
    mov     r0, r5
    mov     r1, r5
    bl      gf_mul_32
    mov     r5, r0
    lsr     r6, r6, #1
    b       gfp_loop
gfp_done:
    mov     r0, r4
    pop     {r4-r6, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* fscx_revolve: r0=A, r1=B, r2=rounds -> r0                          */
/* ------------------------------------------------------------------ */
    .thumb_func
fscx_revolve:
    push    {r4-r7, lr}
    mov     r4, r0
fscxr_loop:
    eor     r5, r4, r1
    ror     r6, r4, #1
    eor     r5, r5, r6
    ror     r6, r1, #1
    eor     r5, r5, r6
    ror     r6, r4, #31
    eor     r5, r5, r6
    ror     r6, r1, #31
    eor     r5, r5, r6
    mov     r4, r5
    subs    r2, r2, #1
    bne     fscxr_loop
    mov     r0, r4
    pop     {r4-r7, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* fscx_single: r0=A, r1=B -> r0=fscx(A,B)                           */
/* ------------------------------------------------------------------ */
    .thumb_func
fscx_single:
    push    {r4-r5, lr}
    eor     r4, r0, r1
    ror     r5, r0, #31
    eor     r4, r4, r5
    ror     r5, r0, #1
    eor     r4, r4, r5
    ror     r5, r1, #31
    eor     r4, r4, r5
    ror     r5, r1, #1
    eor     r4, r4, r5
    mov     r0, r4
    pop     {r4-r5, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* nl_fscx_delta_v2: r0=B -> r0=ROL32(B*((B+1)>>1),8)                */
/* ------------------------------------------------------------------ */
    .thumb_func
nl_fscx_delta_v2:
    push    {r4, lr}
    mov     r4, r0
    add     r0, r0, #1
    lsr     r0, r0, #1
    mul     r0, r0, r4
    ror     r0, r0, #24
    pop     {r4, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* nl_v2_key_is_valid: r0=B -> r0=1 if arc(delta(B)) > 8, else 0       */
/* (test copy of the suite's guard, TODO #169 item 2, #354)           */
/* ------------------------------------------------------------------ */
    .thumb_func
nl_v2_key_is_valid:
    push    {lr}
    bl      nl_fscx_delta_v2
    mvns    r0, r0                  @ z = ~delta(B)
    movs    r1, #23                 @ 3n/4 - 1 erosion passes (TODO #354)
kv_erode:
    and     r0, r0, r0, ror #31     @ z &= ROL(z, 1): every run of ones shrinks by 1
    subs    r1, r1, #1
    bne     kv_erode
    cbnz    r0, kv_invalid          @ a zero run of delta >= 24, i.e. arc <= 8
    movs    r0, #1
    pop     {pc}
kv_invalid:
    movs    r0, #0
    pop     {pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* nl_fscx_v1: r0=A, r1=B -> r0=fscx(A,B) XOR ROL(A+B,8)             */
/* ------------------------------------------------------------------ */
    .thumb_func
nl_fscx_v1:
    push    {r4-r6, lr}
    mov     r4, r0
    bl      fscx_single
    mov     r5, r0
    add     r0, r4, r1
    ror     r0, r0, #24
    eor     r0, r0, r5
    pop     {r4-r6, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* nl_fscx_revolve_v1: r0=A, r1=B, r2=steps -> r0                    */
/* ------------------------------------------------------------------ */
    .thumb_func
nl_fscx_revolve_v1:
    push    {r4-r6, lr}
    mov     r4, r0
    mov     r5, r1
    mov     r6, r2
nlrv1_loop:
    cbz     r6, nlrv1_done
    mov     r0, r4
    mov     r1, r5
    bl      nl_fscx_v1
    mov     r4, r0
    subs    r6, r6, #1
    b       nlrv1_loop
nlrv1_done:
    mov     r0, r4
    pop     {r4-r6, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* nl_fscx_v2: r0=A, r1=B -> r0=fscx(A,B)+delta(B) mod 2^32          */
/* ------------------------------------------------------------------ */
    .thumb_func
nl_fscx_v2:
    push    {r4-r5, lr}
    mov     r4, r1
    bl      fscx_single
    mov     r5, r0
    mov     r0, r4
    bl      nl_fscx_delta_v2
    add     r0, r0, r5
    pop     {r4-r5, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* m_inv_32: r0=X -> r0=M^{-1}(X) via precomputed rotation table     */
/* M^{-1}(X) = XOR of ROL(X,k) for k in {0,2,3,5,6,8,9,...,29,30}   */
/* ------------------------------------------------------------------ */
    .thumb_func
m_inv_32:
    @ r0=X; result in r0; r1=saved X, r2=scratch (all caller-saved)
    mov     r1, r0
    ror     r2, r1, #30
    eor     r0, r0, r2
    ror     r2, r1, #29
    eor     r0, r0, r2
    ror     r2, r1, #27
    eor     r0, r0, r2
    ror     r2, r1, #26
    eor     r0, r0, r2
    ror     r2, r1, #24
    eor     r0, r0, r2
    ror     r2, r1, #23
    eor     r0, r0, r2
    ror     r2, r1, #21
    eor     r0, r0, r2
    ror     r2, r1, #20
    eor     r0, r0, r2
    ror     r2, r1, #18
    eor     r0, r0, r2
    ror     r2, r1, #17
    eor     r0, r0, r2
    ror     r2, r1, #15
    eor     r0, r0, r2
    ror     r2, r1, #14
    eor     r0, r0, r2
    ror     r2, r1, #12
    eor     r0, r0, r2
    ror     r2, r1, #11
    eor     r0, r0, r2
    ror     r2, r1, #9
    eor     r0, r0, r2
    ror     r2, r1, #8
    eor     r0, r0, r2
    ror     r2, r1, #6
    eor     r0, r0, r2
    ror     r2, r1, #5
    eor     r0, r0, r2
    ror     r2, r1, #3
    eor     r0, r0, r2
    ror     r2, r1, #2
    eor     r0, r0, r2
    bx      lr
    .ltorg

/* ------------------------------------------------------------------ */
/* nl_fscx_v2_inv: r0=Y, r1=B -> r0=B XOR M^{-1}((Y-delta(B)) mod 2^32) */
/* ------------------------------------------------------------------ */
    .thumb_func
nl_fscx_v2_inv:
    push    {r4-r5, lr}
    mov     r4, r0
    mov     r5, r1
    mov     r0, r5
    bl      nl_fscx_delta_v2
    sub     r4, r4, r0
    mov     r0, r4
    bl      m_inv_32
    eor     r0, r0, r5
    pop     {r4-r5, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* nl_fscx_revolve_v2: r0=A, r1=B, r2=steps -> r0                    */
/* ------------------------------------------------------------------ */
    .thumb_func
nl_fscx_revolve_v2:
    push    {r4-r6, lr}
    mov     r4, r0
    mov     r5, r1
    mov     r6, r2
nlrv2_loop:
    cbz     r6, nlrv2_done
    mov     r0, r4
    mov     r1, r5
    bl      nl_fscx_v2
    mov     r4, r0
    subs    r6, r6, #1
    b       nlrv2_loop
nlrv2_done:
    mov     r0, r4
    pop     {r4-r6, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* nl_fscx_revolve_v2_inv: r0=Y, r1=B, r2=steps -> r0                */
/* delta(B) precomputed once — b constant throughout the revolve      */
/* ------------------------------------------------------------------ */
    .thumb_func
nl_fscx_revolve_v2_inv:
    push    {r4-r7, lr}
    mov     r4, r0              @ r4 = current y
    mov     r5, r1              @ r5 = B
    mov     r6, r2              @ r6 = steps
    mov     r0, r5
    bl      nl_fscx_delta_v2    @ r0 = delta(B)
    mov     r7, r0              @ r7 = delta (precomputed once)
nlrv2i_loop:
    cbz     r6, nlrv2i_done
    sub     r4, r4, r7          @ z = y - delta  (mod 2^32)
    mov     r0, r4
    bl      m_inv_32            @ r0 = M^{-1}(z)
    eor     r4, r0, r5          @ y = B XOR M^{-1}(z)
    subs    r6, r6, #1
    b       nlrv2i_loop
nlrv2i_done:
    mov     r0, r4
    pop     {r4-r7, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_poly_add: h[i]=(f[i]+g[i])%Q                                   */
/* ------------------------------------------------------------------ */
    .thumb_func
rnl_poly_add:
    push    {r4-r9, lr}
    ldr     r4, =rnl_f_ptr
    ldr     r4, [r4]
    ldr     r5, =rnl_g_ptr
    ldr     r5, [r5]
    ldr     r6, =rnl_h_ptr
    ldr     r6, [r6]
    ldr     r9, =RNL_Q
    mov     r7, #0
rpa_loop:
    cmp     r7, #RNL_N
    bge     rpa_done
    ldr     r0, [r4, r7, lsl #2]
    ldr     r1, [r5, r7, lsl #2]
    add     r0, r0, r1
    cmp     r0, r9
    it      cs
    subcs   r0, r0, r9
    str     r0, [r6, r7, lsl #2]
    add     r7, r7, #1
    b       rpa_loop
rpa_done:
    pop     {r4-r9, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_ntt: in-place NTT/INTT. r0=array r1=0(fwd)/1(inv)              */
    .thumb_func
rnl_ntt:
    push    {r4-r11, lr}
    mov     r4, r0
    mov     r5, r1
    ldr     r11, =rnl_bit_rev_tab
    mov     r6, #0
t_ntt_br:
    cmp     r6, #RNL_N
    bge     t_ntt_br_done
    ldrb    r7, [r11, r6]
    cmp     r6, r7
    bge     t_ntt_br_next
    ldr     r0, [r4, r6, lsl #2]
    ldr     r1, [r4, r7, lsl #2]
    str     r1, [r4, r6, lsl #2]
    str     r0, [r4, r7, lsl #2]
t_ntt_br_next:
    add     r6, r6, #1
    b       t_ntt_br
t_ntt_br_done:
    ldr     r11, =rnl_omega_fwd_tab
    ldr     r12, =rnl_omega_inv_tab
    cmp     r5, #0
    it      ne
    movne   r11, r12
    mov     r8, #2
    mov     r10, #16
t_ntt_stage:
    cmp     r8, #RNL_N
    bgt     t_ntt_stage_done
    lsr     r9, r8, #1
    mov     r6, #0
t_ntt_grp:
    cmp     r6, #RNL_N
    bge     t_ntt_grp_done
    mov     r7, #0
t_ntt_bf:
    cmp     r7, r9
    bge     t_ntt_bf_done
    mul     r0, r7, r10
    ldr     r2, [r11, r0, lsl #2]
    add     r0, r6, r7
    ldr     r3, [r4, r0, lsl #2]
    add     r1, r0, r9
    ldr     r0, [r4, r1, lsl #2]
    umull   r0, r12, r0, r2
    add     r0, r0, r12
    lsr     r12, r0, #16
    uxth    r0, r0
    subs    r0, r0, r12         @ S: the IT MI below reads these flags (TODO #349)
    it      mi
    addmi   r0, r0, #RNL_Q
    add     r12, r3, r0
    ldr     r2, =RNL_Q
    cmp     r12, r2
    it      cs
    subcs   r12, r12, r2
    add     r2, r6, r7
    str     r12, [r4, r2, lsl #2]
    ldr     r2, =RNL_Q
    sub     r12, r3, r0
    add     r12, r12, r2
    cmp     r12, r2
    it      cs
    subcs   r12, r12, r2
    add     r2, r6, r7
    add     r2, r2, r9
    str     r12, [r4, r2, lsl #2]
    add     r7, r7, #1
    b       t_ntt_bf
t_ntt_bf_done:
    add     r6, r6, r8
    b       t_ntt_grp
t_ntt_grp_done:
    lsl     r8, r8, #1
    lsr     r10, r10, #1
    b       t_ntt_stage
t_ntt_stage_done:
    cmp     r5, #0
    beq     t_ntt_inv_done
    ldr     r1, =rnl_inv_n
    ldr     r2, [r1]
    mov     r6, #0
t_ntt_scale:
    cmp     r6, #RNL_N
    bge     t_ntt_inv_done
    ldr     r0, [r4, r6, lsl #2]
    umull   r0, r1, r0, r2
    add     r0, r0, r1
    lsr     r1, r0, #16
    uxth    r0, r0
    subs    r0, r0, r1          @ S: the IT MI below reads these flags (TODO #349)
    it      mi
    addmi   r0, r0, #RNL_Q
    str     r0, [r4, r6, lsl #2]
    add     r6, r6, #1
    b       t_ntt_scale
t_ntt_inv_done:
    pop     {r4-r11, pc}
    .ltorg

/* rnl_poly_mul: h=f*g in Z_q[x]/(x^N+1) via NTT. O(N log N).        */
    .thumb_func
rnl_poly_mul:
    push    {r4-r11, lr}
    ldr     r4, =rnl_f_ptr
    ldr     r4, [r4]
    ldr     r5, =rnl_g_ptr
    ldr     r5, [r5]
    ldr     r6, =rnl_fa
    ldr     r7, =rnl_ga
    ldr     r8, =rnl_psi_pow_tab
    mov     r9, #0
t_rpm_twist:
    cmp     r9, #RNL_N
    bge     t_rpm_twist_done
    ldr     r10, [r8, r9, lsl #2]
    ldr     r11, [r4, r9, lsl #2]
    umull   r0, r1, r11, r10
    add     r0, r0, r1
    lsr     r1, r0, #16
    uxth    r0, r0
    subs    r0, r0, r1          @ S: the IT MI below reads these flags (TODO #349)
    it      mi
    addmi   r0, r0, #RNL_Q
    str     r0, [r6, r9, lsl #2]
    ldr     r11, [r5, r9, lsl #2]
    umull   r0, r1, r11, r10
    add     r0, r0, r1
    lsr     r1, r0, #16
    uxth    r0, r0
    subs    r0, r0, r1          @ S: the IT MI below reads these flags (TODO #349)
    it      mi
    addmi   r0, r0, #RNL_Q
    str     r0, [r7, r9, lsl #2]
    add     r9, r9, #1
    b       t_rpm_twist
t_rpm_twist_done:
    ldr     r0, =rnl_fa
    mov     r1, #0
    bl      rnl_ntt
    ldr     r0, =rnl_ga
    mov     r1, #0
    bl      rnl_ntt
    ldr     r4, =rnl_fa
    ldr     r5, =rnl_ga
    ldr     r6, =rnl_ha
    mov     r9, #0
t_rpm_pw:
    cmp     r9, #RNL_N
    bge     t_rpm_pw_done
    ldr     r10, [r4, r9, lsl #2]
    ldr     r11, [r5, r9, lsl #2]
    umull   r0, r1, r10, r11
    add     r0, r0, r1
    lsr     r1, r0, #16
    uxth    r0, r0
    subs    r0, r0, r1          @ S: the IT MI below reads these flags (TODO #349)
    it      mi
    addmi   r0, r0, #RNL_Q
    str     r0, [r6, r9, lsl #2]
    add     r9, r9, #1
    b       t_rpm_pw
t_rpm_pw_done:
    ldr     r0, =rnl_ha
    mov     r1, #1
    bl      rnl_ntt
    ldr     r3, =rnl_h_ptr
    ldr     r3, [r3]
    ldr     r6, =rnl_ha
    ldr     r8, =rnl_psi_inv_pow_tab
    mov     r9, #0
t_rpm_untwist:
    cmp     r9, #RNL_N
    bge     t_rpm_untwist_done
    ldr     r10, [r8, r9, lsl #2]
    ldr     r11, [r6, r9, lsl #2]
    umull   r0, r1, r11, r10
    add     r0, r0, r1
    lsr     r1, r0, #16
    uxth    r0, r0
    subs    r0, r0, r1          @ S: the IT MI below reads these flags (TODO #349)
    it      mi
    addmi   r0, r0, #RNL_Q
    str     r0, [r3, r9, lsl #2]
    add     r9, r9, #1
    b       t_rpm_untwist
t_rpm_untwist_done:
    pop     {r4-r11, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_round: r0=out, r1=in, r2=from_q, r3=to_p                      */
/* ------------------------------------------------------------------ */
    .thumb_func
rnl_round:
    push    {r4-r9, lr}
    mov     r4, r0
    mov     r5, r1
    mov     r6, r2
    mov     r7, r3
    mov     r8, #0
rr_loop:
    cmp     r8, #RNL_N
    bge     rr_done
    ldr     r0, [r5, r8, lsl #2]
    mul     r0, r0, r7
    lsr     r9, r6, #1
    add     r0, r0, r9
    udiv    r0, r0, r6
    udiv    r9, r0, r7
    mls     r0, r7, r9, r0
    str     r0, [r4, r8, lsl #2]
    add     r8, r8, #1
    b       rr_loop
rr_done:
    pop     {r4-r9, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_lift: r0=out, r1=in, r2=from_p, r3=to_q                       */
/* ------------------------------------------------------------------ */
    .thumb_func
rnl_lift:
    push    {r4-r9, lr}
    mov     r4, r0
    mov     r5, r1
    mov     r6, r2
    mov     r7, r3
    mov     r8, #0
rl_loop:
    cmp     r8, #RNL_N
    bge     rl_done
    ldr     r0, [r5, r8, lsl #2]
    mul     r0, r0, r7
    add     r0, r0, r6, lsr #1     @ += from_p/2 (centered rounding)
    udiv    r0, r0, r6
    udiv    r9, r0, r7
    mls     r0, r7, r9, r0
    str     r0, [r4, r8, lsl #2]
    add     r8, r8, #1
    b       rl_loop
rl_done:
    pop     {r4-r9, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_m_poly: r0=p -> p=1+x+x^{N-1}                                  */
/* ------------------------------------------------------------------ */
    .thumb_func
rnl_m_poly:
    push    {r4-r5, lr}
    mov     r4, r0
    mov     r0, #0
    mov     r5, #RNL_N
    mov     r1, r4
rmp_zero:
    str     r0, [r1], #4
    subs    r5, r5, #1
    bne     rmp_zero
    mov     r0, #1
    str     r0, [r4]
    str     r0, [r4, #4]
    str     r0, [r4, #(RNL_N-1)*4]
    pop     {r4-r5, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_rand_poly: r0=p -> p[i]=prng_next()%Q                          */
/* ------------------------------------------------------------------ */
    .thumb_func
rnl_rand_poly:
    push    {r4-r7, lr}
    mov     r4, r0
    ldr     r7, =RNL_Q
    mov     r5, #0
rrp_loop:
    cmp     r5, #RNL_N
    bge     rrp_done
    bl      prng_next
    udiv    r6, r0, r7
    mls     r0, r7, r6, r0
    str     r0, [r4, r5, lsl #2]
    add     r5, r5, #1
    b       rrp_loop
rrp_done:
    pop     {r4-r7, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_cbd_poly: r0=p -> p[i] = CBD(1) coeff in {RNL_Q-1, 0, 1}      */
/*   raw = prng_next(); a = raw&1; b = (raw>>1)&1; coeff = a-b mod q  */
/* ------------------------------------------------------------------ */
    .thumb_func
rnl_cbd_poly:
    push    {r4-r7, lr}
    mov     r4, r0
    mov     r5, #0
rcp_loop:
    cmp     r5, #RNL_N
    bge     rcp_done
    bl      prng_next
    mov     r6, r0
    and     r6, r6, #1          @ a = raw & 1
    lsr     r0, r0, #1
    and     r0, r0, #1          @ b = (raw>>1) & 1
    sub     r0, r6, r0          @ coeff = a - b
    cmp     r0, #0
    bge     rcp_store
    ldr     r7, =RNL_Q
    add     r0, r0, r7
rcp_store:
    str     r0, [r4, r5, lsl #2]
    add     r5, r5, #1
    b       rcp_loop
rcp_done:
    pop     {r4-r7, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_bits32: r0=poly -> r0=uint32 key                               */
/* ------------------------------------------------------------------ */
    .thumb_func
rnl_bits32:
    push    {r4-r7, lr}
    mov     r4, r0
    mov     r5, #0
    mov     r6, #0
rb_loop:
    cmp     r6, #RNL_N
    bge     rb_done
    ldr     r0, [r4, r6, lsl #2]
    cmp     r0, #1
    blt     rb_next
    mov     r7, #1
    lsl     r7, r7, r6
    orr     r5, r5, r7
rb_next:
    add     r6, r6, #1
    b       rb_loop
rb_done:
    mov     r0, r5
    pop     {r4-r7, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_keygen: r0=s, r1=C_out, r2=m_blind                            */
/* ------------------------------------------------------------------ */
    .thumb_func
rnl_keygen:
    push    {r4-r6, lr}
    mov     r4, r0
    mov     r5, r1
    mov     r6, r2
    mov     r0, r4
    bl      rnl_cbd_poly
    ldr     r0, =rnl_h_ptr
    ldr     r1, =rnl_tmp
    str     r1, [r0]
    ldr     r0, =rnl_f_ptr
    str     r6, [r0]
    ldr     r0, =rnl_g_ptr
    str     r4, [r0]
    bl      rnl_poly_mul
    mov     r0, r5
    ldr     r1, =rnl_tmp
    ldr     r2, =RNL_Q
    ldr     r3, =RNL_P
    bl      rnl_round
    pop     {r4-r6, pc}
    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_hint32: r0=K_poly -> r0=hint_uint32                            */
/*   2-bit hint per coeff; RNL_N/2=16 coefficients used.             */
/*   Thresholds: 6145, 14337, 22529, 30721, 38913, 47105, 55297      */
/* ------------------------------------------------------------------ */
    .thumb_func
rnl_hint32:
    push    {r4-r9, lr}
    mov     r4, r0              @ r4 = K_poly
    mov     r5, #0              @ r5 = hint result
    mov     r6, #0              @ r6 = i
rh32_loop:
    cmp     r6, #(RNL_N/2)
    bge     rh32_done
    ldr     r7, [r4, r6, lsl #2]    @ r7 = c
    mov     r0, #0
    ldr     r8, =6145
    cmp     r7, r8
    blt     rh32_store
    mov     r0, #1
    ldr     r8, =14337
    cmp     r7, r8
    blt     rh32_store
    mov     r0, #2
    ldr     r8, =22529
    cmp     r7, r8
    blt     rh32_store
    mov     r0, #3
    ldr     r8, =30721
    cmp     r7, r8
    blt     rh32_store
    mov     r0, #0
    ldr     r8, =38913
    cmp     r7, r8
    blt     rh32_store
    mov     r0, #1
    ldr     r8, =47105
    cmp     r7, r8
    blt     rh32_store
    mov     r0, #2
    ldr     r8, =55297
    cmp     r7, r8
    blt     rh32_store
    mov     r0, #3
rh32_store:
    lsl     r8, r6, #1          @ r8 = 2*i
    lsl     r0, r0, r8          @ r0 = h << (2*i)
    orr     r5, r5, r0
rh32_next:
    add     r6, r6, #1
    b       rh32_loop
rh32_done:
    mov     r0, r5
    pop     {r4-r9, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_reconcile32: r0=K_poly, r1=hint -> r0=key_uint32               */
/*   b[i] = ((4*c + (2*h+1)*(q/4)) / q) % 4; 16 coefficients.       */
/* ------------------------------------------------------------------ */
    .thumb_func
rnl_reconcile32:
    push    {r4-r9, lr}
    mov     r4, r0              @ r4 = K_poly
    mov     r5, r1              @ r5 = hint
    mov     r7, #0              @ r7 = key result
    mov     r6, #0              @ r6 = i
    ldr     r8, =0x4000         @ r8 = q/4 = 16384
    ldr     r9, =RNL_Q          @ r9 = q = 65537
rc32_loop:
    cmp     r6, #(RNL_N/2)
    bge     rc32_done
    ldr     r0, [r4, r6, lsl #2]    @ r0 = c
    lsl     r0, r0, #2              @ r0 = 4*c
    lsl     r1, r6, #1              @ r1 = 2*i
    lsr     r2, r5, r1              @ r2 = hint >> (2*i)
    and     r2, r2, #3              @ r2 = h
    lsl     r1, r2, #1              @ r1 = 2*h
    add     r1, r1, #1              @ r1 = 2*h+1
    mla     r0, r1, r8, r0          @ r0 = 4*c + (2*h+1)*(q/4)
    mov     r2, #0
    cmp     r0, r9
    blt     rc32_pack
    sub     r0, r0, r9
    mov     r2, #1
    cmp     r0, r9
    blt     rc32_pack
    sub     r0, r0, r9
    mov     r2, #2
    cmp     r0, r9
    blt     rc32_pack
    mov     r2, #3
rc32_pack:
    lsl     r1, r6, #1          @ r1 = 2*i
    lsl     r2, r2, r1          @ r2 = b << (2*i)
    orr     r7, r7, r2
rc32_next:
    add     r6, r6, #1
    b       rc32_loop
rc32_done:
    mov     r0, r7
    pop     {r4-r9, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_agree_full: r0=s, r1=C_other -> r0=key, r1=hint  [reconciler] */
/* ------------------------------------------------------------------ */
    .thumb_func
rnl_agree_full:
    push    {r4-r6, lr}
    mov     r4, r0              @ r4 = s
    mov     r5, r1              @ r5 = C_other

    ldr     r0, =rnl_tmp
    mov     r1, r5
    ldr     r2, =RNL_P
    ldr     r3, =RNL_Q
    bl      rnl_lift

    ldr     r0, =rnl_h_ptr
    ldr     r1, =rnl_tmp2
    str     r1, [r0]
    ldr     r0, =rnl_f_ptr
    str     r4, [r0]
    ldr     r0, =rnl_g_ptr
    ldr     r1, =rnl_tmp
    str     r1, [r0]
    bl      rnl_poly_mul        @ K_poly now in rnl_tmp2

    ldr     r0, =rnl_tmp2
    bl      rnl_hint32          @ r0 = hint
    mov     r6, r0              @ r6 = hint

    ldr     r0, =rnl_tmp2
    mov     r1, r6
    bl      rnl_reconcile32     @ r0 = key

    mov     r1, r6              @ r1 = hint
    pop     {r4-r6, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* rnl_agree_recv: r0=s, r1=C_other, r2=hint -> r0=key  [receiver]   */
/* ------------------------------------------------------------------ */
    .thumb_func
rnl_agree_recv:
    push    {r4-r5, lr}
    mov     r4, r0              @ r4 = s
    mov     r5, r2              @ r5 = hint (save r2 before clobbered)

    ldr     r0, =rnl_tmp
    @ r1 = C_other (still valid)
    ldr     r2, =RNL_P
    ldr     r3, =RNL_Q
    bl      rnl_lift

    ldr     r0, =rnl_h_ptr
    ldr     r1, =rnl_tmp2
    str     r1, [r0]
    ldr     r0, =rnl_f_ptr
    str     r4, [r0]
    ldr     r0, =rnl_g_ptr
    ldr     r1, =rnl_tmp
    str     r1, [r0]
    bl      rnl_poly_mul        @ K_poly now in rnl_tmp2

    ldr     r0, =rnl_tmp2
    mov     r1, r5
    bl      rnl_reconcile32     @ r0 = key

    pop     {r4-r5, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* hfscx_32: r0=x -> r0=hfscx_32(x)  (MMO, v11.0.0, TODO #351)       */
/* C(s,m)=nl(m,s,24)^m; IV=0xA3C5E7B9, LB=0xA3C5E799                 */
/* s=nl(x,IV,24)^x; return nl(LB,s,24)^LB                            */
/* The chaining value is v1's B: under DM (v1.9.0-v10.x) x was B,    */
/* and x in {0, 2^31} made the round affine-nilpotent (§11.75).     */
/* ------------------------------------------------------------------ */
    .thumb_func
hfscx_32:
    push    {r4, r5, lr}
    mov     r4, r0              @ r4 = x  (block 1, A)
    ldr     r1, .LHIV2          @ B = IV_32
    mov     r2, #V1_MODE_STEPS
    bl      nl_fscx_revolve_v1  @ r0 = nl(x, IV, 24)
    eor     r1, r0, r4          @ B = s = result ^ x  (MMO block 1)
    ldr     r5, .LHLB2          @ r5 = LB  (block 2, A)
    mov     r0, r5              @ A = LB
    mov     r2, #V1_MODE_STEPS
    bl      nl_fscx_revolve_v1  @ r0 = nl(LB, s, 24)
    eor     r0, r0, r5          @ result ^ LB  (MMO block 2)
    pop     {r4, r5, pc}
.LHIV2: .word 0xA3C5E7B9
.LHLB2: .word 0xA3C5E799

/* ------------------------------------------------------------------ */
/* The suite's HFSCX-32 MMO chain one word at a time (TODO #348):     */
/* hfscx32_absorb: r0=s, r1=w -> nl(w, s, 24) ^ w                     */
/* hfscx32_final:  r0=s       -> nl(LB, s, 24) ^ LB                   */
/* ------------------------------------------------------------------ */
    .thumb_func
hfscx32_absorb:
    push    {r4, lr}
    mov     r4, r1              @ r4 = w
    mov     r1, r0              @ B = s
    mov     r0, r4              @ A = w
    mov     r2, #V1_MODE_STEPS
    bl      nl_fscx_revolve_v1
    eor     r0, r0, r4
    pop     {r4, pc}

    .thumb_func
hfscx32_final:
    push    {r4, lr}
    mov     r1, r0              @ B = s
    ldr     r4, .LHLB2
    mov     r0, r4              @ A = LB
    mov     r2, #V1_MODE_STEPS
    bl      nl_fscx_revolve_v1
    eor     r0, r0, r4
    pop     {r4, pc}

/* ------------------------------------------------------------------ */
/* hpks_nl_challenge_32: r0=R, r1=msg -> HFSCX-32(0x30000000, R, msg) */
/* ------------------------------------------------------------------ */
    .thumb_func
hpks_nl_challenge_32:
    push    {r4-r6, lr}
    mov     r4, r0
    mov     r5, r1
    ldr     r0, .LHIV2
    mov     r1, #0x30000000
    bl      hfscx32_absorb
    mov     r1, r4
    bl      hfscx32_absorb
    mov     r1, r5
    bl      hfscx32_absorb
    bl      hfscx32_final
    pop     {r4-r6, pc}

/* ------------------------------------------------------------------ */
/* stern_hash1_32: r0=ds, r1=v -> HFSCX-32(0x31000000|ds, v)          */
/* ------------------------------------------------------------------ */
    .thumb_func
stern_hash1_32:
    push    {r4, lr}
    mov     r4, r1
    orr     r1, r0, #0x31000000
    ldr     r0, .LHIV2
    bl      hfscx32_absorb
    mov     r1, r4
    bl      hfscx32_absorb
    bl      hfscx32_final
    pop     {r4, pc}

/* ------------------------------------------------------------------ */
/* stern_hash2_32: r0=ds, r1=a, r2=b -> HFSCX-32(0x31000000|ds, a, b) */
/* ------------------------------------------------------------------ */
    .thumb_func
stern_hash2_32:
    push    {r4-r6, lr}
    mov     r4, r1
    mov     r5, r2
    orr     r1, r0, #0x31000000
    ldr     r0, .LHIV2
    bl      hfscx32_absorb
    mov     r1, r4
    bl      hfscx32_absorb
    mov     r1, r5
    bl      hfscx32_absorb
    bl      hfscx32_final
    pop     {r4-r6, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* stern_matrix_row_32: r0=seed, r1=row -> r0=H[row]                  */
/* ------------------------------------------------------------------ */
    .thumb_func
stern_matrix_row_32:
    push    {r4, lr}
    mov     r4, r0
    eor     r0, r0, r1
    ror     r0, r0, #28
    mov     r1, r4
    mov     r2, #8
    bl      nl_fscx_revolve_v1
    bl      hfscx_32            @ finalize (TODO #88)
    pop     {r4, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* stern_syndrome_32: r0=seed, r1=e -> r0=syndrome (16-bit)           */
/* ------------------------------------------------------------------ */
    .thumb_func
stern_syndrome_32:
    push    {r4-r8, lr}
    mov     r4, r0
    mov     r5, r1
    mov     r6, #0
    mov     r7, #0
tsds_loop:
    cmp     r7, #SDF_NROWS
    bge     tsds_done
    mov     r0, r4
    mov     r1, r7
    bl      stern_matrix_row_32
    and     r0, r0, r5
    eor     r0, r0, r0, lsr #16
    eor     r0, r0, r0, lsr #8
    eor     r0, r0, r0, lsr #4
    eor     r0, r0, r0, lsr #2
    eor     r0, r0, r0, lsr #1
    and     r0, r0, #1
    lsl     r0, r0, r7
    orr     r6, r6, r0
    add     r7, r7, #1
    b       tsds_loop
tsds_done:
    mov     r0, r6
    pop     {r4-r8, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* stern_popcount_eq2: r0=v -> r0=1 iff popcount==2                   */
/* ------------------------------------------------------------------ */
    .thumb_func
stern_popcount_eq2:
    cbz     r0, tspeq2_fail
    sub     r1, r0, #1
    ands    r0, r0, r1
    beq     tspeq2_fail
    sub     r1, r0, #1
    tst     r0, r1
    bne     tspeq2_fail
    mov     r0, #1
    bx      lr
tspeq2_fail:
    mov     r0, #0
    bx      lr

/* ------------------------------------------------------------------ */
/* stern_gen_perm_32: r0=pi_seed -> writes sdf_perm[0..31]            */
/* ------------------------------------------------------------------ */
    .thumb_func
stern_gen_perm_32:
    push    {r4-r9, lr}
    mov     r4, r0
    ror     r5, r4, #28
    mov     r6, r4
    ldr     r7, =sdf_perm
    mov     r8, #0
tsgp_init:
    cmp     r8, #SDF_N
    bge     tsgp_init_done
    strb    r8, [r7, r8]
    add     r8, r8, #1
    b       tsgp_init
tsgp_init_done:
    mov     r8, #31
tsgp_loop:
    cmp     r8, #1
    blt     tsgp_done
    mov     r0, r6
    mov     r1, r5
    bl      nl_fscx_v1
    mov     r6, r0
    add     r9, r8, #1
    udiv    r0, r6, r9
    mul     r0, r0, r9
    sub     r9, r6, r0
    ldrb    r0, [r7, r8]
    ldrb    r1, [r7, r9]
    strb    r1, [r7, r8]
    strb    r0, [r7, r9]
    sub     r8, r8, #1
    b       tsgp_loop
tsgp_done:
    pop     {r4-r9, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* stern_apply_perm_32: r0=v -> r0=apply sdf_perm to bits of v        */
/* ------------------------------------------------------------------ */
    .thumb_func
stern_apply_perm_32:
    push    {r4-r7, lr}
    mov     r4, r0
    ldr     r5, =sdf_perm
    mov     r6, #0
    mov     r7, #0
tsap_loop:
    cmp     r7, #SDF_N
    bge     tsap_done
    lsr     r0, r4, r7
    tst     r0, #1
    beq     tsap_next
    ldrb    r0, [r5, r7]
    mov     r1, #1
    lsl     r1, r1, r0
    orr     r6, r6, r1
tsap_next:
    add     r7, r7, #1
    b       tsap_loop
tsap_done:
    mov     r0, r6
    pop     {r4-r7, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* stern_rand_error_32: no args -> r0 = weight-2 error vector         */
/* ------------------------------------------------------------------ */
    .thumb_func
stern_rand_error_32:
    push    {r4-r7, lr}
    ldr     r4, =sdf_perm
    mov     r5, #0
tsre_init:
    cmp     r5, #SDF_N
    bge     tsre_init_done
    strb    r5, [r4, r5]
    add     r5, r5, #1
    b       tsre_init
tsre_init_done:
    bl      prng_next
    mov     r5, #32
    udiv    r6, r0, r5
    mul     r6, r6, r5
    sub     r6, r0, r6
    ldrb    r0, [r4, #31]
    ldrb    r1, [r4, r6]
    strb    r1, [r4, #31]
    strb    r0, [r4, r6]
    bl      prng_next
    mov     r5, #31
    udiv    r6, r0, r5
    mul     r6, r6, r5
    sub     r6, r0, r6
    ldrb    r0, [r4, #30]
    ldrb    r1, [r4, r6]
    strb    r1, [r4, #30]
    strb    r0, [r4, r6]
    ldrb    r5, [r4, #31]
    ldrb    r6, [r4, #30]
    mov     r0, #1
    lsl     r0, r0, r5
    mov     r1, #1
    lsl     r1, r1, r6
    orr     r0, r0, r1
    pop     {r4-r7, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* stern_fs_challenges_32: r0=out_ptr -> writes 4 challenges          */
/* reads t_sdf_msg, sdf_c0, sdf_c1, sdf_c2                           */
/* ------------------------------------------------------------------ */
    .thumb_func
stern_fs_challenges_32:
    push    {r4-r9, lr}
    mov     r9, r0
    ldr     r0, =0xA3C5E7B9     @ chSt = absorb(IV, TAG|0)  (TODO #348)
    mov     r1, #0x31000000
    bl      hfscx32_absorb
    mov     r4, r0
    ldr     r5, =t_sdf_msg
    ldr     r5, [r5]
    mov     r0, r4
    mov     r1, r5
    bl      hfscx32_absorb
    mov     r4, r0
    mov     r8, #0
tsfc_round_loop:
    cmp     r8, #SDF_ROUNDS
    bge     tsfc_round_done
    ldr     r5, =sdf_c0
    ldr     r5, [r5, r8, lsl #2]
    mov     r0, r4
    mov     r1, r5
    bl      hfscx32_absorb
    mov     r4, r0
    ldr     r5, =sdf_c1
    ldr     r5, [r5, r8, lsl #2]
    mov     r0, r4
    mov     r1, r5
    bl      hfscx32_absorb
    mov     r4, r0
    ldr     r5, =sdf_c2
    ldr     r5, [r5, r8, lsl #2]
    mov     r0, r4
    mov     r1, r5
    bl      hfscx32_absorb
    mov     r4, r0
    add     r8, r8, #1
    b       tsfc_round_loop
tsfc_round_done:
    mov     r0, r4
    bl      hfscx32_final       @ HFSCX-32 final block (TODO #348)
    mov     r4, r0
    mov     r8, #0
tsfc_chal_loop:
    cmp     r8, #SDF_ROUNDS
    bge     tsfc_done
    mov     r0, r4
    mov     r1, r8
    bl      nl_fscx_v1
    mov     r4, r0
    mov     r5, #3
    udiv    r6, r4, r5
    mul     r6, r6, r5
    sub     r6, r4, r6
    str     r6, [r9, r8, lsl #2]
    add     r8, r8, #1
    b       tsfc_chal_loop
tsfc_done:
    pop     {r4-r9, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* hpks_stern_f_sign_32: uses t_sdf_e, t_sdf_seed, t_sdf_msg         */
/* fills sdf_c0..c2, sdf_b, sdf_respA, sdf_respB                     */
/* ------------------------------------------------------------------ */
    .thumb_func
hpks_stern_f_sign_32:
    push    {r4-r11, lr}
    ldr     r10, =t_sdf_e
    ldr     r10, [r10]
    ldr     r11, =t_sdf_seed
    ldr     r11, [r11]
    mov     r4, #0
thsfs_loop:
    cmp     r4, #SDF_ROUNDS
    bge     thsfs_loop_done
    bl      stern_rand_error_32
    mov     r5, r0
    eor     r6, r10, r5
    bl      prng_next
    mov     r7, r0
    mov     r0, r7
    bl      stern_gen_perm_32
    mov     r0, r5
    bl      stern_apply_perm_32
    mov     r8, r0
    mov     r0, r6
    bl      stern_apply_perm_32
    mov     r9, r0
    mov     r0, r11
    mov     r1, r5
    bl      stern_syndrome_32
    mov     r2, r0              @ r2 = hr
    mov     r1, r7              @ r1 = pi
    mov     r0, #1              @ ds = 1
    bl      stern_hash2_32
    ldr     r3, =sdf_c0
    str     r0, [r3, r4, lsl #2]
    mov     r1, r8              @ r1 = sr
    mov     r0, #2              @ ds = 2
    bl      stern_hash1_32
    ldr     r3, =sdf_c1
    str     r0, [r3, r4, lsl #2]
    mov     r1, r9              @ r1 = sy
    mov     r0, #3              @ ds = 3
    bl      stern_hash1_32
    ldr     r3, =sdf_c2
    str     r0, [r3, r4, lsl #2]
    ldr     r3, =sdf_r_tmp
    str     r5, [r3, r4, lsl #2]
    ldr     r3, =sdf_y_tmp
    str     r6, [r3, r4, lsl #2]
    ldr     r3, =sdf_pi_tmp
    str     r7, [r3, r4, lsl #2]
    ldr     r3, =sdf_sr_tmp
    str     r8, [r3, r4, lsl #2]
    ldr     r3, =sdf_sy_tmp
    str     r9, [r3, r4, lsl #2]
    add     r4, r4, #1
    b       thsfs_loop
thsfs_loop_done:
    ldr     r0, =sdf_chals_tmp
    bl      stern_fs_challenges_32
    mov     r4, #0
thsfs_resp_loop:
    cmp     r4, #SDF_ROUNDS
    bge     thsfs_resp_done
    ldr     r3, =sdf_chals_tmp
    ldr     r5, [r3, r4, lsl #2]
    ldr     r3, =sdf_b
    str     r5, [r3, r4, lsl #2]
    cmp     r5, #0
    beq     thsfs_case0
    cmp     r5, #1
    beq     thsfs_case1
    ldr     r3, =sdf_pi_tmp
    ldr     r0, [r3, r4, lsl #2]
    ldr     r3, =sdf_respA
    str     r0, [r3, r4, lsl #2]
    ldr     r3, =sdf_y_tmp
    ldr     r0, [r3, r4, lsl #2]
    ldr     r3, =sdf_respB
    str     r0, [r3, r4, lsl #2]
    b       thsfs_resp_next
thsfs_case0:
    ldr     r3, =sdf_sr_tmp
    ldr     r0, [r3, r4, lsl #2]
    ldr     r3, =sdf_respA
    str     r0, [r3, r4, lsl #2]
    ldr     r3, =sdf_sy_tmp
    ldr     r0, [r3, r4, lsl #2]
    ldr     r3, =sdf_respB
    str     r0, [r3, r4, lsl #2]
    b       thsfs_resp_next
thsfs_case1:
    ldr     r3, =sdf_pi_tmp
    ldr     r0, [r3, r4, lsl #2]
    ldr     r3, =sdf_respA
    str     r0, [r3, r4, lsl #2]
    ldr     r3, =sdf_r_tmp
    ldr     r0, [r3, r4, lsl #2]
    ldr     r3, =sdf_respB
    str     r0, [r3, r4, lsl #2]
thsfs_resp_next:
    add     r4, r4, #1
    b       thsfs_resp_loop
thsfs_resp_done:
    pop     {r4-r11, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* hpks_stern_f_verify_32: -> r0=1 valid, 0 invalid                   */
/* reads t_sdf_seed, t_sdf_syn and sdf_* signature arrays             */
/* ------------------------------------------------------------------ */
    .thumb_func
hpks_stern_f_verify_32:
    push    {r4-r11, lr}
    ldr     r0, =sdf_chals_tmp
    bl      stern_fs_challenges_32
    mov     r4, #0
thsfv_chal_chk:
    cmp     r4, #SDF_ROUNDS
    bge     thsfv_chal_ok
    ldr     r3, =sdf_chals_tmp
    ldr     r5, [r3, r4, lsl #2]
    ldr     r3, =sdf_b
    ldr     r6, [r3, r4, lsl #2]
    cmp     r5, r6
    bne     thsfv_fail
    add     r4, r4, #1
    b       thsfv_chal_chk
thsfv_chal_ok:
    ldr     r10, =t_sdf_seed
    ldr     r10, [r10]
    ldr     r11, =t_sdf_syn
    ldr     r11, [r11]
    mov     r4, #0
thsfv_round_loop:
    cmp     r4, #SDF_ROUNDS
    bge     thsfv_pass
    ldr     r3, =sdf_b
    ldr     r5, [r3, r4, lsl #2]
    ldr     r3, =sdf_respA
    ldr     r6, [r3, r4, lsl #2]
    ldr     r3, =sdf_respB
    ldr     r7, [r3, r4, lsl #2]
    cmp     r5, #0
    beq     thsfv_case0
    cmp     r5, #1
    beq     thsfv_case1
    @ case 2
    mov     r0, r10
    mov     r1, r7
    bl      stern_syndrome_32
    eor     r0, r0, r11
    mov     r2, r0              @ r2 = hy^synd
    mov     r1, r6              @ r1 = pi
    mov     r0, #1              @ ds = 1
    bl      stern_hash2_32
    ldr     r3, =sdf_c0
    ldr     r1, [r3, r4, lsl #2]
    cmp     r0, r1
    bne     thsfv_fail
    mov     r0, r6
    bl      stern_gen_perm_32
    mov     r0, r7
    bl      stern_apply_perm_32
    mov     r1, r0              @ r1 = apply_perm result
    mov     r0, #3              @ ds = 3
    bl      stern_hash1_32
    ldr     r3, =sdf_c2
    ldr     r1, [r3, r4, lsl #2]
    cmp     r0, r1
    bne     thsfv_fail
    b       thsfv_round_next
thsfv_case0:
    mov     r1, r6              @ r1 = sr
    mov     r0, #2              @ ds = 2
    bl      stern_hash1_32
    ldr     r3, =sdf_c1
    ldr     r1, [r3, r4, lsl #2]
    cmp     r0, r1
    bne     thsfv_fail
    mov     r1, r7              @ r1 = sy
    mov     r0, #3              @ ds = 3
    bl      stern_hash1_32
    ldr     r3, =sdf_c2
    ldr     r1, [r3, r4, lsl #2]
    cmp     r0, r1
    bne     thsfv_fail
    mov     r0, r6
    bl      stern_popcount_eq2
    cbz     r0, thsfv_fail
    b       thsfv_round_next
thsfv_case1:
    mov     r0, r7
    bl      stern_popcount_eq2
    cbz     r0, thsfv_fail
    mov     r0, r10
    mov     r1, r7
    bl      stern_syndrome_32
    mov     r2, r0              @ r2 = H·r^T
    mov     r1, r6              @ r1 = pi
    mov     r0, #1              @ ds = 1
    bl      stern_hash2_32
    ldr     r3, =sdf_c0
    ldr     r1, [r3, r4, lsl #2]
    cmp     r0, r1
    bne     thsfv_fail
    mov     r0, r6
    bl      stern_gen_perm_32
    mov     r0, r7
    bl      stern_apply_perm_32
    mov     r1, r0              @ r1 = apply_perm result
    mov     r0, #2              @ ds = 2
    bl      stern_hash1_32
    ldr     r3, =sdf_c1
    ldr     r1, [r3, r4, lsl #2]
    cmp     r0, r1
    bne     thsfv_fail
thsfv_round_next:
    add     r4, r4, #1
    b       thsfv_round_loop
thsfv_pass:
    mov     r0, #1
    pop     {r4-r11, pc}
thsfv_fail:
    mov     r0, #0
    pop     {r4-r11, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* hpke_stern_f_encap_32: fills t_sdf_e_prime, t_sdf_ct, t_sdf_K_enc */
/* ------------------------------------------------------------------ */
    .thumb_func
hpke_stern_f_encap_32:
    push    {r4-r5, lr}
    bl      stern_rand_error_32
    mov     r4, r0
    ldr     r3, =t_sdf_e_prime
    str     r4, [r3]
    ldr     r5, =t_sdf_seed
    ldr     r5, [r5]
    mov     r0, r5
    mov     r1, r4
    bl      stern_syndrome_32
    ldr     r3, =t_sdf_ct
    str     r0, [r3]
    mov     r2, r4              @ r2 = e'
    mov     r1, r5              @ r1 = seed
    mov     r0, #4              @ ds = 4
    bl      stern_hash2_32
    ldr     r3, =t_sdf_K_enc
    str     r0, [r3]
    pop     {r4-r5, pc}

    .ltorg

/* ------------------------------------------------------------------ */
/* hpke_stern_f_decap_known_32: r0=e' -> r0=K=hash2(seed,e')         */
/* ------------------------------------------------------------------ */
    .thumb_func
hpke_stern_f_decap_known_32:
    push    {r4, lr}
    mov     r4, r0              @ e'
    ldr     r1, =t_sdf_seed
    ldr     r1, [r1]            @ r1 = seed
    mov     r2, r4              @ r2 = e'
    mov     r0, #4              @ ds = 4
    bl      stern_hash2_32
    pop     {r4, pc}

    .ltorg

/* t13_swap_ring: ring_in's two members trade places */
    .thumb_func
t13_swap_ring:
    ldr     r12, =ring_in
    ldm     r12, {r0-r3}
    str     r2, [r12]
    str     r3, [r12, #4]
    str     r0, [r12, #8]
    str     r1, [r12, #12]
    bx      lr

/* ------------------------------------------------------------------ */
/* HPKS-Stern-Ring (TODO #424): ONE Stern proof over the ring, the    */
/* construction of SPEC.md §11.2 at N=32 with the 32-bit primitives   */
/* (the Arduino port's hpks_stern_ring_sign_32 is the reference):     */
/* H~ = diag([H_0|s_0], [H_1|s_1]) over the ring sorted by (seed,     */
/* syndrome); the signer j proves z = (0..e_j..0 ; unit(j)) in ker H~ */
/* and in S (one block of weight t, its indicator set), hidden by a   */
/* block shuffle tau and per-block pi_b.  c0 = H1(ps, H~ r),          */
/* c1 = H2(salt1, PI r), c2 = H3(salt2, PI y); D = H0(2, k, rounds,   */
/* msg, ring, commitments); b from H6(D, ctr) bytes, 255 rejected.    */
/* ring_sig = D, then per round the unopened commitment and 8 words:  */
/*   b=0: c0, s1, s2, PI r (3), PI y (3)                              */
/*   b=1: c2, ps, s1, r (3), 0,0,0     b=2: c1, ps, s2, y (3), 0,0,0  */
/* H_ds(w..) = HFSCX-32(0x32000000|ds, w..).  Replaced the OR-        */
/* composition, forgeable with no member's key.  DEMO ONLY.           */
/* ------------------------------------------------------------------ */

/* ring_hash_32: r0=ds, r1=word ptr, r2=n -> r0 = H_ds(words) */
    .thumb_func
ring_hash_32:
    push    {r4-r6, lr}
    mov     r4, r1
    mov     r5, r2
    orr     r1, r0, #0x32000000 @ RING32_TAG | ds
    ldr     r0, =0xA3C5E7B9     @ HFSCX-32 IV
    bl      hfscx32_absorb
rh_loop:
    cmp     r5, #0
    beq     rh_done
    ldr     r1, [r4], #4
    bl      hfscx32_absorb
    sub     r5, r5, #1
    b       rh_loop
rh_done:
    bl      hfscx32_final
    pop     {r4-r6, pc}

/* ring_canon_32: ring_in (seed0, syn0, seed1, syn1 as given) ->      */
/* ring_canon sorted by (seed, syndrome); r0 = 1 if swapped, 0 if     */
/* not, -1 for a ring listing one member twice.                       */
    .thumb_func
ring_canon_32:
    ldr     r0, =ring_in
    ldr     r1, [r0]
    ldr     r2, [r0, #4]
    ldr     r3, [r0, #8]
    ldr     r12, [r0, #12]
    ldr     r0, =ring_canon
    cmp     r1, r3
    bhi     rc_swap
    bne     rc_keep
    cmp     r2, r12
    bhi     rc_swap
    bne     rc_keep
    mvn     r0, #0              @ duplicate member
    bx      lr
rc_keep:
    str     r1, [r0]
    str     r2, [r0, #4]
    str     r3, [r0, #8]
    str     r12, [r0, #12]
    mov     r0, #0
    bx      lr
rc_swap:
    str     r3, [r0]
    str     r12, [r0, #4]
    str     r1, [r0, #8]
    str     r2, [r0, #12]
    mov     r0, #1
    bx      lr

    .ltorg

/* ring_perms_32: r0=ps -> ring_tau = H4(ps) & 1, ring_perm[b] =      */
/* gen_perm(H5(ps, b)) for b = 0, 1                                   */
    .thumb_func
ring_perms_32:
    push    {r4-r7, lr}
    ldr     r6, =ring_hw
    str     r0, [r6]
    mov     r0, #4
    mov     r1, r6
    mov     r2, #1
    bl      ring_hash_32
    and     r0, r0, #1
    ldr     r1, =ring_tau
    str     r0, [r1]
    mov     r4, #0              @ b
rp_loop:
    str     r4, [r6, #4]
    mov     r0, #5
    mov     r1, r6
    mov     r2, #2
    bl      ring_hash_32
    bl      stern_gen_perm_32   @ -> sdf_perm
    ldr     r0, =sdf_perm
    ldr     r1, =ring_perm
    add     r1, r1, r4, lsl #5
    mov     r2, #32
rp_copy:
    ldrb    r3, [r0], #1
    strb    r3, [r1], #1
    subs    r2, r2, #1
    bne     rp_copy
    add     r4, r4, #1
    cmp     r4, #2
    blt     rp_loop
    pop     {r4-r7, pc}

/* ring_apply_32: r0=src (x0, x1, c), r1=dst -> dst = PI(src):        */
/* dst[b^tau] = pi_b(src[b]); indicator bit b moves to b^tau          */
    .thumb_func
ring_apply_32:
    push    {r4-r8, lr}
    mov     r4, r0
    mov     r5, r1
    mov     r6, #0              @ b
    mov     r7, #0              @ permuted indicator
    ldr     r8, =ring_tau
    ldr     r8, [r8]
ra_loop:
    ldr     r0, =ring_perm
    add     r0, r0, r6, lsl #5
    ldr     r1, =sdf_perm
    mov     r2, #32
ra_copy:
    ldrb    r3, [r0], #1
    strb    r3, [r1], #1
    subs    r2, r2, #1
    bne     ra_copy
    ldr     r0, [r4, r6, lsl #2]
    bl      stern_apply_perm_32
    eor     r1, r6, r8          @ b ^ tau
    str     r0, [r5, r1, lsl #2]
    ldr     r0, [r4, #8]
    lsr     r0, r0, r6
    and     r0, r0, #1
    lsl     r0, r0, r1
    orr     r7, r7, r0
    add     r6, r6, #1
    cmp     r6, #2
    blt     ra_loop
    str     r7, [r5, #8]
    pop     {r4-r8, pc}

    .ltorg

/* ring_htilde_32: r0=v (x0, x1, c) -> r0 = (H_0 x0 ^ c_0 s_0) |      */
/* (H_1 x1 ^ c_1 s_1) << 16, branchless in c                          */
    .thumb_func
ring_htilde_32:
    push    {r4-r8, lr}
    mov     r4, r0
    mov     r5, #0              @ b
    mov     r6, #0              @ result
    ldr     r7, =ring_canon
rt_loop:
    ldr     r0, [r7, r5, lsl #3]    @ seed_b
    ldr     r1, [r4, r5, lsl #2]    @ x_b
    bl      stern_syndrome_32
    ldr     r1, [r4, #8]
    lsr     r1, r1, r5
    and     r1, r1, #1
    neg     r1, r1                  @ 0 or 0xFFFFFFFF
    add     r2, r7, r5, lsl #3
    ldr     r2, [r2, #4]            @ syn_b
    and     r1, r1, r2
    eor     r0, r0, r1
    lsl     r1, r5, #4
    lsl     r0, r0, r1
    orr     r6, r6, r0
    add     r5, r5, #1
    cmp     r5, #2
    blt     rt_loop
    mov     r0, r6
    pop     {r4-r8, pc}

/* ring_in_S_32: r0=v -> r0 = 1 iff c is one bit and its block alone  */
/* is non-zero, of weight t                                           */
    .thumb_func
ring_in_S_32:
    push    {r4, lr}
    mov     r4, r0
    ldr     r1, [r4, #8]
    cmp     r1, #1
    beq     rs_first
    cmp     r1, #2
    beq     rs_second
    b       rs_fail
rs_first:
    ldr     r0, [r4, #4]
    cmp     r0, #0
    bne     rs_fail
    ldr     r0, [r4]
    bl      stern_popcount_eq2
    pop     {r4, pc}
rs_second:
    ldr     r0, [r4]
    cmp     r0, #0
    bne     rs_fail
    ldr     r0, [r4, #4]
    bl      stern_popcount_eq2
    pop     {r4, pc}
rs_fail:
    mov     r0, #0
    pop     {r4, pc}

/* ring_challenges_32: r0=D -> ring_b[0..rounds-1]: the bytes of      */
/* H6(D, ctr), low byte first, 255 rejected, b = byte mod 3           */
    .thumb_func
ring_challenges_32:
    push    {r4-r8, lr}
    ldr     r6, =ring_cw
    str     r0, [r6]
    mov     r0, #0
    str     r0, [r6, #4]        @ ctr
    mov     r5, #0              @ challenges so far
    ldr     r4, =ring_b
rch_outer:
    cmp     r5, #SDF_ROUNDS
    bge     rch_done
    mov     r0, #6
    mov     r1, r6
    mov     r2, #2
    bl      ring_hash_32
    mov     r7, r0
    mov     r8, #4
rch_inner:
    cmp     r8, #0
    beq     rch_next
    cmp     r5, #SDF_ROUNDS
    bge     rch_next
    and     r0, r7, #0xFF
    cmp     r0, #0xFF
    beq     rch_skip
    mov     r1, #3
    udiv    r2, r0, r1
    mls     r0, r2, r1, r0      @ byte mod 3
    str     r0, [r4, r5, lsl #2]
    add     r5, r5, #1
rch_skip:
    lsr     r7, r7, #8
    sub     r8, r8, #1
    b       rch_inner
rch_next:
    ldr     r0, [r6, #4]
    add     r0, r0, #1
    str     r0, [r6, #4]
    b       rch_outer
rch_done:
    pop     {r4-r8, pc}

/* ring_digest_32: r0=msg -> r0 = D = H0(2, k, rounds, msg, ring,     */
/* commitments); the commitments are already in ring_dbuf[8..]        */
    .thumb_func
ring_digest_32:
    push    {r4, lr}
    ldr     r4, =ring_dbuf
    mov     r1, #2
    str     r1, [r4]            @ version
    str     r1, [r4, #4]        @ k
    mov     r1, #SDF_ROUNDS
    str     r1, [r4, #8]
    str     r0, [r4, #12]       @ msg
    ldr     r0, =ring_canon
    ldr     r1, [r0]
    str     r1, [r4, #16]
    ldr     r1, [r0, #4]
    str     r1, [r4, #20]
    ldr     r1, [r0, #8]
    str     r1, [r4, #24]
    ldr     r1, [r0, #12]
    str     r1, [r4, #28]
    mov     r0, #0
    mov     r1, r4
    mov     r2, #RING_DW
    bl      ring_hash_32
    pop     {r4, pc}

    .ltorg

/* hpks_stern_ring_sign_32: ring_in, ring_msg, ring_e (the signer's   */
/* secret), ring_j (its index in ring_in) -> ring_sig; r0 = 1, or 0   */
/* for a ring listing one member twice                                */
    .thumb_func
hpks_stern_ring_sign_32:
    push    {r3-r11, lr}
    bl      ring_canon_32
    cmp     r0, #0
    blt     rsg_fail
    ldr     r1, =ring_j
    ldr     r1, [r1]
    eor     r9, r1, r0          @ the signer's canonical index
    ldr     r10, =ring_z
    mov     r0, #0
    str     r0, [r10]
    str     r0, [r10, #4]
    ldr     r1, =ring_e
    ldr     r1, [r1]
    str     r1, [r10, r9, lsl #2]
    mov     r0, #1
    lsl     r0, r0, r9
    str     r0, [r10, #8]       @ z = (0..e..0 ; unit(j))
    mov     r4, #0              @ round
rsg_round:
    cmp     r4, #SDF_ROUNDS
    bge     rsg_rounds_done
    mov     r0, #12
    mul     r11, r4, r0         @ 12*i: 3-word slot offset
    ldr     r5, =ring_r
    add     r5, r5, r11
    bl      prng_next
    str     r0, [r5]
    bl      prng_next
    str     r0, [r5, #4]
    bl      prng_next
    and     r0, r0, #3
    str     r0, [r5, #8]
    bl      prng_next
    mov     r8, r0              @ ps
    ldr     r1, =ring_ps
    str     r0, [r1, r4, lsl #2]
    bl      prng_next
    ldr     r1, =ring_s1
    str     r0, [r1, r4, lsl #2]
    bl      prng_next
    ldr     r1, =ring_s2
    str     r0, [r1, r4, lsl #2]
    ldr     r6, =ring_y         @ y = z ^ r
    add     r6, r6, r11
    ldr     r0, [r10]
    ldr     r1, [r5]
    eor     r0, r0, r1
    str     r0, [r6]
    ldr     r0, [r10, #4]
    ldr     r1, [r5, #4]
    eor     r0, r0, r1
    str     r0, [r6, #4]
    ldr     r0, [r10, #8]
    ldr     r1, [r5, #8]
    eor     r0, r0, r1
    str     r0, [r6, #8]
    mov     r0, r8
    bl      ring_perms_32
    mov     r0, r5
    ldr     r1, =ring_pr
    add     r1, r1, r11
    bl      ring_apply_32
    mov     r0, r6
    ldr     r1, =ring_py
    add     r1, r1, r11
    bl      ring_apply_32
    ldr     r7, =ring_hw
    mov     r0, r5              @ c0 = H1(ps, H~ r)
    bl      ring_htilde_32
    str     r8, [r7]
    str     r0, [r7, #4]
    mov     r0, #1
    mov     r1, r7
    mov     r2, #2
    bl      ring_hash_32
    ldr     r1, =ring_dbuf
    add     r1, r1, r11
    str     r0, [r1, #32]
    ldr     r1, =ring_s1        @ c1 = H2(s1, PI r)
    ldr     r0, [r1, r4, lsl #2]
    ldr     r12, =ring_pr
    bl      rsg_pack4
    mov     r0, #2
    mov     r1, r7
    mov     r2, #4
    bl      ring_hash_32
    ldr     r1, =ring_dbuf
    add     r1, r1, r11
    str     r0, [r1, #36]
    ldr     r1, =ring_s2        @ c2 = H3(s2, PI y)
    ldr     r0, [r1, r4, lsl #2]
    ldr     r12, =ring_py
    bl      rsg_pack4
    mov     r0, #3
    mov     r1, r7
    mov     r2, #4
    bl      ring_hash_32
    ldr     r1, =ring_dbuf
    add     r1, r1, r11
    str     r0, [r1, #40]
    add     r4, r4, #1
    b       rsg_round
rsg_rounds_done:
    ldr     r0, =ring_msg
    ldr     r0, [r0]
    bl      ring_digest_32
    ldr     r10, =ring_sig
    str     r0, [r10]
    bl      ring_challenges_32
    mov     r4, #0
rsg_fill:
    cmp     r4, #SDF_ROUNDS
    bge     rsg_filled
    mov     r0, #36
    mul     r5, r4, r0
    add     r5, r5, r10
    add     r5, r5, #4          @ the round's 9 words
    mov     r0, #12
    mul     r11, r4, r0
    mov     r0, #0
    mov     r2, #0
rsg_zero:
    str     r0, [r5, r2, lsl #2]
    add     r2, r2, #1
    cmp     r2, #9
    blt     rsg_zero
    ldr     r1, =ring_b
    ldr     r6, [r1, r4, lsl #2]
    ldr     r7, =ring_dbuf
    add     r7, r7, r11
    add     r7, r7, #32         @ this round's c0, c1, c2
    cmp     r6, #0
    bne     rsg_fill_b12
    ldr     r0, [r7]
    str     r0, [r5]            @ c0 unopened
    ldr     r1, =ring_s1
    ldr     r0, [r1, r4, lsl #2]
    str     r0, [r5, #4]
    ldr     r1, =ring_s2
    ldr     r0, [r1, r4, lsl #2]
    str     r0, [r5, #8]
    ldr     r12, =ring_pr
    add     r12, r12, r11
    ldm     r12, {r0-r2}
    add     r3, r5, #12
    stm     r3, {r0-r2}
    ldr     r12, =ring_py
    add     r12, r12, r11
    ldm     r12, {r0-r2}
    add     r3, r5, #24
    stm     r3, {r0-r2}
    b       rsg_fill_next
rsg_fill_b12:
    cmp     r6, #1
    bne     rsg_fill_b2
    ldr     r0, [r7, #8]
    str     r0, [r5]            @ c2 unopened
    ldr     r1, =ring_s1
    ldr     r0, [r1, r4, lsl #2]
    str     r0, [r5, #8]
    ldr     r12, =ring_r
    b       rsg_fill_common
rsg_fill_b2:
    ldr     r0, [r7, #4]
    str     r0, [r5]            @ c1 unopened
    ldr     r1, =ring_s2
    ldr     r0, [r1, r4, lsl #2]
    str     r0, [r5, #8]
    ldr     r12, =ring_y
rsg_fill_common:
    add     r12, r12, r11
    ldm     r12, {r0-r2}
    add     r3, r5, #12
    stm     r3, {r0-r2}
    ldr     r1, =ring_ps
    ldr     r0, [r1, r4, lsl #2]
    str     r0, [r5, #4]
rsg_fill_next:
    add     r4, r4, #1
    b       rsg_fill
rsg_filled:
    mov     r0, #1
    pop     {r3-r11, pc}
rsg_fail:
    mov     r0, #0
    pop     {r3-r11, pc}

/* rsg_pack4: r0=salt, r12=3-word array base, r11=slot offset ->      */
/* ring_hw = (salt, the slot's 3 words)                               */
    .thumb_func
rsg_pack4:
    ldr     r3, =ring_hw
    str     r0, [r3]
    add     r12, r12, r11
    ldr     r0, [r12]
    str     r0, [r3, #4]
    ldr     r0, [r12, #4]
    str     r0, [r3, #8]
    ldr     r0, [r12, #8]
    str     r0, [r3, #12]
    bx      lr

    .ltorg

/* hpks_stern_ring_verify_32: r0=msg; ring_in, ring_sig -> r0 = 1     */
/* iff every opening is well-formed and the commitments it rebuilds   */
/* hash to the signature's D                                          */
    .thumb_func
hpks_stern_ring_verify_32:
    push    {r3-r11, lr}
    mov     r9, r0              @ msg
    bl      ring_canon_32
    cmp     r0, #0
    blt     rvf_fail
    ldr     r10, =ring_sig
    ldr     r0, [r10]
    bl      ring_challenges_32
    mov     r4, #0
rvf_round:
    cmp     r4, #SDF_ROUNDS
    bge     rvf_digest
    mov     r0, #36
    mul     r5, r4, r0
    add     r5, r5, r10
    add     r5, r5, #4          @ o = the round's 9 words
    mov     r0, #12
    mul     r11, r4, r0
    ldr     r6, =ring_dbuf
    add     r6, r6, r11
    add     r6, r6, #32         @ c = this round's c0, c1, c2
    ldr     r7, =ring_hw
    ldr     r1, =ring_b
    ldr     r8, [r1, r4, lsl #2]
    cmp     r8, #0
    bne     rvf_b12
    ldr     r0, [r5, #20]       @ b=0: PI r, PI y indicators are 2 bits
    ldr     r1, [r5, #32]
    orr     r0, r0, r1
    lsrs    r0, r0, #2
    bne     rvf_fail
    ldr     r3, =ring_v         @ PI z = PI r ^ PI y must be in S
    ldr     r0, [r5, #12]
    ldr     r1, [r5, #24]
    eor     r0, r0, r1
    str     r0, [r3]
    ldr     r0, [r5, #16]
    ldr     r1, [r5, #28]
    eor     r0, r0, r1
    str     r0, [r3, #4]
    ldr     r0, [r5, #20]
    ldr     r1, [r5, #32]
    eor     r0, r0, r1
    str     r0, [r3, #8]
    mov     r0, r3
    bl      ring_in_S_32
    cmp     r0, #0
    beq     rvf_fail
    ldr     r0, [r5]
    str     r0, [r6]            @ c0 as sent
    ldr     r0, [r5, #4]
    add     r12, r5, #12
    bl      rvf_pack4
    mov     r0, #2
    mov     r1, r7
    mov     r2, #4
    bl      ring_hash_32
    str     r0, [r6, #4]        @ c1 = H2(s1, PI r)
    ldr     r0, [r5, #8]
    add     r12, r5, #24
    bl      rvf_pack4
    mov     r0, #3
    mov     r1, r7
    mov     r2, #4
    bl      ring_hash_32
    str     r0, [r6, #8]        @ c2 = H3(s2, PI y)
    b       rvf_next
rvf_b12:
    ldr     r0, [r5, #24]       @ b=1,2: the unused words are zero
    ldr     r1, [r5, #28]
    orr     r0, r0, r1
    ldr     r1, [r5, #32]
    orr     r0, r0, r1
    cmp     r0, #0
    bne     rvf_fail
    ldr     r0, [r5, #20]       @ and the indicator is 2 bits
    lsrs    r0, r0, #2
    bne     rvf_fail
    ldr     r0, [r5, #4]
    bl      ring_perms_32
    add     r0, r5, #12
    ldr     r1, =ring_v
    bl      ring_apply_32       @ ring_v = PI(r or y)
    add     r0, r5, #12
    bl      ring_htilde_32
    ldr     r1, [r5, #4]
    str     r1, [r7]
    str     r0, [r7, #4]
    mov     r0, #1
    mov     r1, r7
    mov     r2, #2
    bl      ring_hash_32
    str     r0, [r6]            @ c0 = H1(ps, H~ v)
    ldr     r0, [r5, #8]
    ldr     r12, =ring_v
    bl      rvf_pack4
    cmp     r8, #1
    bne     rvf_b2
    mov     r0, #2
    mov     r1, r7
    mov     r2, #4
    bl      ring_hash_32
    str     r0, [r6, #4]        @ c1 = H2(s1, PI r)
    ldr     r0, [r5]
    str     r0, [r6, #8]        @ c2 as sent
    b       rvf_next
rvf_b2:
    mov     r0, #3
    mov     r1, r7
    mov     r2, #4
    bl      ring_hash_32
    str     r0, [r6, #8]        @ c2 = H3(s2, PI y)
    ldr     r0, [r5]
    str     r0, [r6, #4]        @ c1 as sent
rvf_next:
    add     r4, r4, #1
    b       rvf_round
rvf_digest:
    mov     r0, r9
    bl      ring_digest_32
    ldr     r1, [r10]
    cmp     r0, r1
    bne     rvf_fail
    mov     r0, #1
    pop     {r3-r11, pc}
rvf_fail:
    mov     r0, #0
    pop     {r3-r11, pc}

/* rvf_pack4: r0=salt, r12=3 words -> ring_hw = (salt, the 3 words)   */
    .thumb_func
rvf_pack4:
    ldr     r3, =ring_hw
    str     r0, [r3]
    ldr     r0, [r12]
    str     r0, [r3, #4]
    ldr     r0, [r12, #4]
    str     r0, [r3, #8]
    ldr     r0, [r12, #8]
    str     r0, [r3, #12]
    bx      lr

    .ltorg

    .section .note.GNU-stack,"",%progbits
