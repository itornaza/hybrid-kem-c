/*
 * test_hkem_roundtrip.c
 *
 * Tests that HKEM encaps and decaps agree, and that two encaps on the same key
 * give different results.
 *
 * Verifies: FR-05 (partial), FR-07
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
#include "hkem.h"

int main(void)
{
    int     rc = EXIT_FAILURE; /* Assume failure until every step passes */
    uint8_t pk[HKEM_PUBLICKEYBYTES];
    uint8_t sk[HKEM_SECRETKEYBYTES];
    uint8_t ct[HKEM_CIPHERTEXTBYTES];
    uint8_t ct_again[HKEM_CIPHERTEXTBYTES];
    uint8_t ss_encaps[HKEM_SHAREDSECRETBYTES];
    uint8_t ss_encaps_again[HKEM_SHAREDSECRETBYTES];
    uint8_t ss_decaps[HKEM_SHAREDSECRETBYTES];
    uint8_t ss_decaps_again[HKEM_SHAREDSECRETBYTES];

    /* Key generation */
    if (hkem_keygen(pk, sk) != HKEM_OK) {
        (void)fprintf(stderr, "keygen failed\n");
        goto cleanup;
    }

    /* Roundtrip */
    if (hkem_encaps(ct, ss_encaps, pk) != HKEM_OK) {
        (void)fprintf(stderr, "first encaps failed\n");
        goto cleanup;
    }
    if (hkem_encaps(ct_again, ss_encaps_again, pk) != HKEM_OK) {
        (void)fprintf(stderr, "second encaps failed\n");
        goto cleanup;
    }
    if (hkem_decaps(ss_decaps, ct, sk) != HKEM_OK) {
        (void)fprintf(stderr, "first decaps failed\n");
        goto cleanup;
    }
    if (hkem_decaps(ss_decaps_again, ct_again, sk) != HKEM_OK) {
        (void)fprintf(stderr, "second decaps failed\n");
        goto cleanup;
    }

    /* Checks */

    /* Check running encapsulation again produces a different ciphertext */
    if (memcmp(ct, ct_again, HKEM_CIPHERTEXTBYTES) == 0) {
        (void)fprintf(stderr, "encaps randomisation cts are equal, failed,\n");
        goto cleanup;
    }

    /* Check running encapsulation again produces different shared secret */
    if (memcmp(ss_encaps, ss_encaps_again, HKEM_SHAREDSECRETBYTES) == 0) {
        (void)fprintf(stderr, "encaps randomisation shared secrets "
                      "are equal, failed,\n");
        goto cleanup;
    }

    /* Check encapsulation and decapsulation generate the same shared secret */
    if (memcmp(ss_encaps, ss_decaps, HKEM_SHAREDSECRETBYTES) != 0) {
        (void)fprintf(stderr, "first encaps and decaps shared secrets are "
                      "different, failed\n");
        goto cleanup;
    }
    if (memcmp(ss_encaps_again, ss_decaps_again, HKEM_SHAREDSECRETBYTES) != 0) {
        (void)fprintf(stderr, "second encaps and decaps shared secrets are "
                      "different, failed\n");
        goto cleanup;
    }

    rc = EXIT_SUCCESS; /* Reached only if everything passed */

cleanup:
    /* Wipe secrets */
    OPENSSL_cleanse(sk, HKEM_SECRETKEYBYTES);
    OPENSSL_cleanse(ss_encaps, HKEM_SHAREDSECRETBYTES);
    OPENSSL_cleanse(ss_encaps_again, HKEM_SHAREDSECRETBYTES);
    OPENSSL_cleanse(ss_decaps, HKEM_SHAREDSECRETBYTES);
    OPENSSL_cleanse(ss_decaps_again, HKEM_SHAREDSECRETBYTES);

    return rc;
}
