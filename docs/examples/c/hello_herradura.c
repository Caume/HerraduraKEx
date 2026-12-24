/*  hello_herradura.c — Minimal C integration example for the Herradura suite.
 *
 *  Build:
 *    gcc -O2 -I../../.. hello_herradura.c -o hello_herradura
 *
 *  Run:
 *    ./hello_herradura
 *
 *  Demonstrates HKEX-GF key exchange, HSKE, HPKS, HPKE and HSKE-NL-A3-AEAD
 *  using the header-only herradura.h library.  No other source files or link
 *  flags needed.
 *
 *  What to deploy (SECURITY.md is authoritative): HKEX-GF, HSKE, HPKS and HPKE
 *  are the classical quartet, rated demo-only / not for production.  For data,
 *  use HSKE-NL-A3-AEAD (`hske-nla3 --aead` in the CLIs), the last section here,
 *  under a key from HKEX-RNL (see the Python and Go examples).  Exits non-zero
 *  if any check fails.
 */

#include <stdio.h>
#include "../../../src/c/herradura.h"

static int failed = 0;

static void check(int ok, const char *good, const char *bad)
{
    printf("%s %s\n", ok ? "\xe2\x9c\x93" : "\xe2\x9c\x97", ok ? good : bad);
    if (!ok) failed++;
}

int main(void)
{
    FILE *urnd = fopen("/dev/urandom", "rb");
    if (!urnd) { perror("/dev/urandom"); return 1; }

    /* ── HKEX-GF: Diffie-Hellman over GF(2^256)* ──────────────────────── */
    printf("=== HKEX-GF key exchange ===\n");

    BitArray alice_priv = BA_INIT, alice_pub = BA_INIT, bob_priv = BA_INIT, bob_pub = BA_INIT;
    BitArray alice_shared = BA_INIT, bob_shared = BA_INIT;

    ba_rand(&alice_priv, urnd);
    ba_rand(&bob_priv,   urnd);

    hkex_gf_pubkey(&alice_priv, &alice_pub);   /* Alice: pub = g^priv  */
    hkex_gf_pubkey(&bob_priv,   &bob_pub);     /* Bob:   pub = g^priv  */

    hkex_gf_agree(&alice_priv, &bob_pub,   &alice_shared); /* Alice: bob_pub^alice_priv */
    hkex_gf_agree(&bob_priv,   &alice_pub, &bob_shared);   /* Bob:   alice_pub^bob_priv */

    ba_print_hex("Alice shared: ", &alice_shared);
    ba_print_hex("Bob   shared: ", &bob_shared);
    check(ba_equal(&alice_shared, &bob_shared),
          "shared secrets agree", "shared secrets differ!");

    /* ── HSKE: symmetric encryption with the derived shared key ──────── */
    printf("\n=== HSKE symmetric encryption ===\n");

    BitArray plaintext = BA_INIT, ciphertext = BA_INIT, recovered = BA_INIT;
    ba_rand(&plaintext, urnd);

    hske_encrypt(&plaintext,  &alice_shared, &ciphertext);
    hske_decrypt(&ciphertext, &alice_shared, &recovered);

    ba_print_hex("Plaintext : ", &plaintext);
    ba_print_hex("Ciphertext: ", &ciphertext);
    ba_print_hex("Recovered : ", &recovered);
    check(ba_equal(&plaintext, &recovered),
          "decryption correct", "decryption failed!");

    /* ── HPKS: Schnorr signature ─────────────────────────────────────── */
    printf("\n=== HPKS Schnorr signature ===\n");

    BitArray msg = BA_INIT, R = BA_INIT, s = BA_INIT;
    ba_rand(&msg, urnd);

    hpks_sign(&msg, &alice_priv, &R, &s, urnd);
    check(hpks_verify(&msg, &alice_pub, &R, &s),
          "signature verified", "signature invalid!");

    /* ── HPKE: El Gamal encryption ───────────────────────────────────── */
    printf("\n=== HPKE El Gamal encryption ===\n");

    BitArray ct_hpke = BA_INIT, R_hpke = BA_INIT, dec_hpke = BA_INIT;
    ba_rand(&plaintext, urnd);

    hpke_encrypt(&plaintext, &alice_pub, &R_hpke, &ct_hpke, urnd);
    hpke_decrypt(&ct_hpke, &R_hpke, &alice_priv, &dec_hpke);

    ba_print_hex("Plaintext : ", &plaintext);
    ba_print_hex("Ciphertext: ", &ct_hpke);
    ba_print_hex("Decrypted : ", &dec_hpke);
    check(ba_equal(&plaintext, &dec_hpke),
          "decryption correct", "decryption failed!");

    /* ── HSKE-NL-A3-AEAD: the recommended symmetric cipher (TODO #430) ── */
    /* Encrypt-then-MAC over a counter keystream from NL-FSCX v3.  The key
     * here is the HKEX-GF secret only to keep the example short; in a real
     * deployment derive it from HKEX-RNL.  Never reuse a (key, nonce) pair. */
    printf("\n=== HSKE-NL-A3-AEAD (authenticated encryption) ===\n");

    BitArray nonce = BA_INIT;
    const uint8_t pt[] = "hello, Herradura";
    const uint8_t ad[] = "header-v1";
    uint8_t ct[sizeof pt], out[sizeof pt], tag[32];
    ba_rand(&nonce, urnd);

    hske_nla3_aead_encrypt(&alice_shared, &nonce, ad, sizeof ad - 1,
                           pt, sizeof pt, ct, tag);
    check(hske_nla3_aead_decrypt(&bob_shared, &nonce, ad, sizeof ad - 1,
                                 ct, sizeof ct, tag, out)
          && memcmp(out, pt, sizeof pt) == 0,
          "AEAD round-trip correct", "AEAD round-trip failed!");
    ct[0] ^= 1;
    check(!hske_nla3_aead_decrypt(&bob_shared, &nonce, ad, sizeof ad - 1,
                                  ct, sizeof ct, tag, out),
          "tampered ciphertext rejected", "tampered ciphertext accepted!");

    fclose(urnd);
    return failed ? 1 : 0;
}
