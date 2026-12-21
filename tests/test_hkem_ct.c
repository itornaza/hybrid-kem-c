/*
 * test_hkem_ct.c
 *
 * Checks with Valgrind memcheck (ctgrind) that hkem_decaps has no branches or
 * memory indexes that depend on the secret key.
 *
 * Verifies: SEC-10
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include <openssl/crypto.h>
#include "hkem.h"

int main(void)
{
    int     rc  = 0;
    int     ret = HKEM_OK;
    uint8_t seed[HKEM_KEYGEN_SEEDBYTES];
    uint8_t pk[HKEM_PUBLICKEYBYTES];
    uint8_t sk[HKEM_SECRETKEYBYTES];
    uint8_t ss_enc[HKEM_SHAREDSECRETBYTES];
    uint8_t ss_dec[HKEM_SHAREDSECRETBYTES];
    uint8_t ss_tmp[HKEM_SHAREDSECRETBYTES];
    uint8_t ct[HKEM_CIPHERTEXTBYTES];
    size_t  i;

    /* Initialise seed */
    for (i = 0U; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(i + 1U);
    }

    /* Initialise with generating keys and encapsulating */
    if (rc == 0) {
        if (hkem_keygen_derand(pk, sk, seed) != HKEM_OK) {
            (void)fprintf(stderr, "hkem_keygen_derand, failed\n");
            rc = 1;
        }
    }
    if (rc == 0) {
        if (hkem_encaps(ct, ss_enc, pk) != HKEM_OK) {
            (void)fprintf(stderr, "hkem_encaps, failed\n");
            rc = 1;
        }
    }

    /* sk is the long-term secret: an attacker can time hkem_decaps against
     * ciphertexts of their choosing */
    if (rc == 0) {
        VALGRIND_MAKE_MEM_UNDEFINED(sk, sizeof(sk));
    }

    /* Decapsulate the valid ciphertext */
    if (rc == 0) {
        ret = hkem_decaps(ss_dec, ct, sk);

        /* public by design: decaps fails only on a public small-order ct */
        VALGRIND_MAKE_MEM_DEFINED(&ret, sizeof(ret));

        /* end of analysed region: ss_dec leaves hkem_decaps */
        VALGRIND_MAKE_MEM_DEFINED(ss_dec, sizeof(ss_dec));

        if (ret != HKEM_OK) {
            (void)fprintf(stderr, "hkem_decaps, failed\n");
            rc = 1;
        }
        if ((rc == 0)
            && (memcmp(ss_enc, ss_dec, sizeof(ss_dec)) != 0)) {
            (void)fprintf(stderr, "ss encaps and decaps mismatch, failed\n");
            rc = 1;
        }
    }

    /* Tamper with the ML-KEM part (ct_M comes first) and decapsulate */
    if (rc == 0) {
        ct[0] ^= 0x01U;
        ret = hkem_decaps(ss_tmp, ct, sk);

        /* public by design: decaps fails only on a public small-order ct */
        VALGRIND_MAKE_MEM_DEFINED(&ret, sizeof(ret));

        /* end of analysed region: ss_tmp leaves hkem_decaps */
        VALGRIND_MAKE_MEM_DEFINED(ss_tmp, sizeof(ss_tmp));

        if (ret != HKEM_OK) {
            (void)fprintf(stderr, "hkem_decaps tampered, failed\n");
            rc = 1;
        }
        if ((rc == 0)
            && (memcmp(ss_enc, ss_tmp, sizeof(ss_tmp)) == 0)) {
            (void)fprintf(stderr, "ss encaps and tampered decaps are equal,"
                          " failed\n");
            rc = 1;
        }
    }

    /* Wipe secrets */
    OPENSSL_cleanse(seed, HKEM_KEYGEN_SEEDBYTES);
    OPENSSL_cleanse(sk, HKEM_SECRETKEYBYTES);
    OPENSSL_cleanse(ss_enc, HKEM_SHAREDSECRETBYTES);
    OPENSSL_cleanse(ss_dec, HKEM_SHAREDSECRETBYTES);
    OPENSSL_cleanse(ss_tmp, HKEM_SHAREDSECRETBYTES);

    return rc;
}
