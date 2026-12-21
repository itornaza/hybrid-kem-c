/*
 * test_hkem_tamper.c
 *
 * Tampered-ciphertext tests for hybrid-kem-c.
 *
 * Verifies: IF-04
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
#include "hkem.h"

int main(void)
{
    int     rc = 0;
    uint8_t pk[HKEM_PUBLICKEYBYTES];
    uint8_t sk[HKEM_SECRETKEYBYTES];
    uint8_t ct[HKEM_CIPHERTEXTBYTES];
    uint8_t ct_bad[HKEM_CIPHERTEXTBYTES];
    uint8_t ss_enc[HKEM_SHAREDSECRETBYTES];
    uint8_t ss_dec[HKEM_SHAREDSECRETBYTES];

    if (hkem_keygen(pk, sk) != HKEM_OK) {
        (void)fprintf(stderr, "hkem_keygen failed\n");
        rc = 1;
    }
    if (rc == 0) {
        if (hkem_encaps(ct, ss_enc, pk) != HKEM_OK) {
            (void)fprintf(stderr, "hkem_encaps failed\n");
            rc = 1;
        }
    }

    /* Case 1: flip a bit in ct_M (implicit rejection) */
    if (rc == 0) {
        memcpy(ct_bad, ct, sizeof(ct));
        ct_bad[0] ^= 0x01U;
        if (hkem_decaps(ss_dec, ct_bad, sk) != HKEM_OK) {
            (void)fprintf(stderr, "tampered ct_M returned error, failed\n");
            rc = 1;
        } else if (memcmp(ss_enc, ss_dec, sizeof(ss_enc)) == 0) {
            (void)fprintf(stderr, "tampered ct_M produced matching ss, "
                          "failed\n");
            rc = 1;
        }
    }

    /* Case 2: flip a bit in ct_X (different shared secret, no error) */
    if (rc == 0) {
        memcpy(ct_bad, ct, sizeof(ct));
        ct_bad[HKEM_CIPHERTEXTBYTES - 1U] ^= 0x01U;
        if (hkem_decaps(ss_dec, ct_bad, sk) != HKEM_OK) {
            (void)fprintf(stderr, "tampered ct_X returned error, failed\n");
            rc = 1;
        } else if (memcmp(ss_enc, ss_dec, sizeof(ss_enc)) == 0) {
            (void)fprintf(stderr, "tampered ct_X produced matching ss, "
                          "failed\n");
            rc = 1;
        }
    }

    /* Wipe secrets */
    OPENSSL_cleanse(sk, HKEM_SECRETKEYBYTES);
    OPENSSL_cleanse(ss_enc, HKEM_SHAREDSECRETBYTES);
    OPENSSL_cleanse(ss_dec, HKEM_SHAREDSECRETBYTES);

    return rc;
}
