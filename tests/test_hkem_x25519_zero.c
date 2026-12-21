/*
 * test_hkem_x25519_zero.c
 *
 * Test X25519 all-zero shared secret is rejected with HKEM_ERR_X25519.
 *
 * Verifies: IF-07
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <openssl/crypto.h>
#include "hkem.h"
#include "xwing_params.h"

static const uint8_t zeros_ct[HKEM_CIPHERTEXTBYTES];
static const uint8_t zeros_ss[HKEM_SHAREDSECRETBYTES];

static int test_zero_pk_x(void);
static int test_zero_ct_x(void);

int main(void)
{
    int failures = 0;

    failures += test_zero_pk_x();
    failures += test_zero_ct_x();

    return (failures == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}

/*
 * Keygen, zero pk_X (the last 32 bytes of pk), then encaps. Passes if encaps
 * returns HKEM_ERR_X25519 and leaves ct and ss all zero.
 */
static int test_zero_pk_x(void)
{
    int     rc = 1; /* Assume failure until every step passes */
    uint8_t pk[HKEM_PUBLICKEYBYTES];
    uint8_t sk[HKEM_SECRETKEYBYTES];
    uint8_t ct[HKEM_CIPHERTEXTBYTES];
    uint8_t ss[HKEM_SHAREDSECRETBYTES];

    /* Prefill outputs with non-zero bytes so the zero checks can fail */
    (void)memset(ct, 0xAA, sizeof(ct));
    (void)memset(ss, 0xAA, sizeof(ss));

    /* Key generation */
    if (hkem_keygen(pk, sk) != HKEM_OK) {
        (void)fprintf(stderr, "keygen failed\n");
        goto cleanup;
    }

    /* Zeroise pk_X */
    (void)memset(&pk[HKEM_PUBLICKEYBYTES - XWING_X25519_BYTES], 0,
                 XWING_X25519_BYTES);

    /* Encapsulate with zeroised pk_X */
    if (hkem_encaps(ct, ss, pk) != HKEM_ERR_X25519) {
        (void)fprintf(stderr, "encaps did not reject zero pk_X\n");
        goto cleanup;
    }

    /* Check ct and ss are all zeroes */
    if (memcmp(ct, zeros_ct, sizeof(ct)) != 0) {
        (void)fprintf(stderr, "ct not zeroised after rejection\n");
        goto cleanup;
    }
    if (memcmp(ss, zeros_ss, sizeof(ss)) != 0) {
        (void)fprintf(stderr, "ss not zeroised after rejection\n");
        goto cleanup;
    }

    rc = 0; /* Reached only if everything passed */

cleanup:
    /* Wipe secrets */
    OPENSSL_cleanse(sk, HKEM_SECRETKEYBYTES);
    OPENSSL_cleanse(ss, HKEM_SHAREDSECRETBYTES);

    return rc;
}

/*
 * Keygen and a valid encaps, zero ct_X (the last 32 bytes of ct), then decaps
 * with the real sk. Passes if decaps returns HKEM_ERR_X25519 and leaves ss
 * all zero.
 */
static int test_zero_ct_x(void)
{
    int     rc = 1; /* Assume failure until every step passes */
    uint8_t pk[HKEM_PUBLICKEYBYTES];
    uint8_t sk[HKEM_SECRETKEYBYTES];
    uint8_t ct[HKEM_CIPHERTEXTBYTES];
    uint8_t ss[HKEM_SHAREDSECRETBYTES];

    /* Key generation and encapsulation */
    if (hkem_keygen(pk, sk) != HKEM_OK) {
        (void)fprintf(stderr, "keygen failed\n");
        goto cleanup;
    }
    if (hkem_encaps(ct, ss, pk) != HKEM_OK) {
        (void)fprintf(stderr, "encaps failed\n");
        goto cleanup;
    }

    /* Prefill ss with non-zero bytes so the zero check can fail */
    (void)memset(ss, 0xAA, sizeof(ss));

    /* Zeroise ct_X */
    (void)memset(&ct[HKEM_CIPHERTEXTBYTES - XWING_X25519_BYTES], 0,
                 XWING_X25519_BYTES);

    /* Decaps with sk */
    if (hkem_decaps(ss, ct, sk) != HKEM_ERR_X25519) {
        (void)fprintf(stderr, "decaps did not reject zero ct_X\n");
        goto cleanup;
    }

    /* Check ss is all zeroes */
    if (memcmp(ss, zeros_ss, sizeof(ss)) != 0) {
        (void)fprintf(stderr, "ss not zeroised after rejection\n");
        goto cleanup;
    }

    rc = 0; /* Reached only if everything passed */

cleanup:
    /* Wipe secrets */
    OPENSSL_cleanse(sk, HKEM_SECRETKEYBYTES);
    OPENSSL_cleanse(ss, HKEM_SHAREDSECRETBYTES);

    return rc;
}
