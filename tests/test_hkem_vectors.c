/*
 * test_hkem_vectors.c
 *
 * Verifies HKEM results against the X-Wing test vectors from
 * draft-connolly-cfrg-xwing-kem-11, Appendix C.
 *
 * Verifies: FR-06, FR-09, FR-10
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
#include "xwing_vectors.h"

static int hex_2_bytes(const char *hex, uint8_t out[], size_t len);

int main(void)
{
    int fails = 0;

    /* Vector buffers */
    uint8_t seed_vec[HKEM_KEYGEN_SEEDBYTES];
    uint8_t sk_vec[HKEM_SECRETKEYBYTES];
    uint8_t pk_vec[HKEM_PUBLICKEYBYTES];
    uint8_t ct_vec[HKEM_CIPHERTEXTBYTES];
    uint8_t eseed_vec[HKEM_ENCAPS_SEEDBYTES];
    uint8_t ss_vec[HKEM_SHAREDSECRETBYTES];

    /* Library buffers */
    uint8_t sk_hkem[HKEM_SECRETKEYBYTES];
    uint8_t pk_hkem[HKEM_PUBLICKEYBYTES];
    uint8_t ct_hkem[HKEM_CIPHERTEXTBYTES];
    uint8_t ss_hkem[HKEM_SHAREDSECRETBYTES];
    uint8_t ss_dec_hkem[HKEM_SHAREDSECRETBYTES];

    for (size_t i = 0; i < XWING_VECTORS; i++) {

        /* Decode seed from vector */
        if (hex_2_bytes(vectors[i].seed, seed_vec, HKEM_KEYGEN_SEEDBYTES)
            != 0) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] seed failed\n", i);
            continue;
        }

        /* Check vector sk and seed are equal */
        if (hex_2_bytes(vectors[i].sk, sk_vec, HKEM_SECRETKEYBYTES) != 0) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] sk decode failed\n", i);
            continue;
        } else if ((memcmp(seed_vec, sk_vec, HKEM_SECRETKEYBYTES)
                   != 0)) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] sk and seed mismatch, "
                          "failed\n", i);
        }

        /* Decode pk from vector */
        if (hex_2_bytes(vectors[i].pk, pk_vec, HKEM_PUBLICKEYBYTES) != 0) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] pk decode failed\n", i);
            continue;
        }

        /* Get pk and sk from library keygen */
        if (hkem_keygen_derand(pk_hkem, sk_hkem, seed_vec) != HKEM_OK) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] hkem keygen failed\n", i);
            continue;
        }

        /* Check pk from vectors and library are equal */
        if (memcmp(pk_vec, pk_hkem, HKEM_PUBLICKEYBYTES) != 0) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] pk mismatch, failed\n", i);
        }

        /* Check sk from vectors and library are equal */
        if (memcmp(sk_vec, sk_hkem, HKEM_SECRETKEYBYTES) != 0) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] sk mismatch, failed\n", i);
        }

        /* Decode eseed from vector */
        if (hex_2_bytes(vectors[i].eseed, eseed_vec, HKEM_ENCAPS_SEEDBYTES)
                        != 0) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] eseed decode failed\n", i);
            continue;
        }

        /* Decode ct from vector */
        if (hex_2_bytes(vectors[i].ct, ct_vec, HKEM_CIPHERTEXTBYTES) != 0) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] ct decode failed\n", i);
            continue;
        }

        /* Decode ss from vector */
        if (hex_2_bytes(vectors[i].ss, ss_vec, HKEM_SHAREDSECRETBYTES) != 0) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] ss decode failed\n", i);
            continue;
        }

        /* Get ct, ss from library encaps */
        if (hkem_encaps_derand(ct_hkem, ss_hkem, pk_hkem, eseed_vec)
            != HKEM_OK) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] hkem encaps failed\n", i);
            continue;
        }

        /* Check ct from vectors and library are equal */
        if (memcmp(ct_vec, ct_hkem, HKEM_CIPHERTEXTBYTES) != 0) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] ct mismatch, failed\n", i);
        }

        /* Check ss from vectors and library encaps are equal */
        if (memcmp(ss_vec, ss_hkem, HKEM_SHAREDSECRETBYTES) != 0) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] encaps ss mismatch, "
                          "failed\n", i);
        }

        /* Get ss from library decaps */
        if (hkem_decaps(ss_dec_hkem, ct_vec, sk_vec) != HKEM_OK) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] hkem decaps failed\n", i);
            continue;
        }

        /* Compare ss from vectors and library decaps are equal  */
        if (memcmp(ss_vec, ss_dec_hkem, HKEM_SHAREDSECRETBYTES) != 0) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] decaps ss mismatch, "
                          "failed\n", i);
        }

        /* Compare ss from library encaps and decaps are equal */
        if (memcmp(ss_dec_hkem, ss_hkem, HKEM_SHAREDSECRETBYTES) != 0) {
            ++fails;
            (void)fprintf(stderr, "test_vectors[%zu] ss from library encaps "
                          "and decaps mismatch, failed\n", i);
        }
    } /* end for */

    /* Wipe secrets */
    OPENSSL_cleanse(seed_vec, HKEM_KEYGEN_SEEDBYTES);
    OPENSSL_cleanse(sk_vec, HKEM_SECRETKEYBYTES);
    OPENSSL_cleanse(eseed_vec, HKEM_ENCAPS_SEEDBYTES);
    OPENSSL_cleanse(ss_vec, HKEM_SHAREDSECRETBYTES);
    OPENSSL_cleanse(sk_hkem, HKEM_SECRETKEYBYTES);
    OPENSSL_cleanse(ss_hkem, HKEM_SHAREDSECRETBYTES);
    OPENSSL_cleanse(ss_dec_hkem, HKEM_SHAREDSECRETBYTES);

    return (fails == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}

static int hex_2_bytes(const char *hex, uint8_t out[], size_t len)
{
    int rc = 0;

    /* Input checks */
    if ((hex == NULL) || (out == NULL)) {
        (void)fprintf(stderr, "hex_2_bytes arguments fail\n");
        rc = 1;
        goto cleanup;
    }
    if (strlen(hex) != (2 * len)) {
        (void)fprintf(stderr, "hex_2_bytes input vector length fail\n");
        rc = 1;
        goto cleanup;
    }

    /* Convert hex input to byte output */
    for (size_t i = 0; i < (len * 2); i += 2) {
        uint8_t high = 0U;
        uint8_t low  = 0U;

        /* hex 0-9, a-f or A-F for the first hex char */
        if ((hex[i] >= '0') && (hex[i] <= '9')) {
            high = (uint8_t)(hex[i] - '0');
        } else if ((hex[i] >= 'a') && (hex[i] <= 'f')) {
            high = (uint8_t)(hex[i] - 'a' + 10);
        } else if ((hex[i] >= 'A') && (hex[i] <= 'F')) {
            high = (uint8_t)(hex[i] - 'A' + 10);
        } else {
            (void)fprintf(stderr, "hex_2_bytes text character fail\n");
            rc = 1;
            goto cleanup;
        }

        /* hex 0-9, a-f or A-F for the second hex char */
        if ((hex[i + 1] >= '0') && (hex[i + 1] <= '9')) {
            low = (uint8_t)(hex[i + 1] - '0');
        } else if ((hex[i + 1] >= 'a') && (hex[i + 1] <= 'f')) {
            low = (uint8_t)(hex[i + 1] - 'a' + 10);
        } else if ((hex[i + 1] >= 'A') && (hex[i + 1] <= 'F')) {
            low = (uint8_t)(hex[i + 1] - 'A' + 10);
        } else {
            (void)fprintf(stderr, "hex_2_bytes text character fail\n");
            rc = 1;
            goto cleanup;
        }

        /* Combine into bytes */
        out[i / 2] = (uint8_t)((high << 4) | low);
    }

cleanup:
    /* Wipe secrets */
    if ((rc != 0) && (out != NULL)) {
        OPENSSL_cleanse(out, len);
    }

    return rc;
}
