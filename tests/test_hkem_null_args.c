/*
 * test_hkem_null_args.c
 *
 * Tests that HKEM returns HKEM_ERR_ARG and writes nothing when any of the
 * pointer arguments is NULL.
 *
 * Verifies: IF-03
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "hkem.h"

int main(void)
{
    int     rc = EXIT_FAILURE; /* Assume failure until every step passes */
    uint8_t fails = 0;
    uint8_t sk[HKEM_SECRETKEYBYTES];
    uint8_t pk[HKEM_PUBLICKEYBYTES];
    uint8_t seed[HKEM_KEYGEN_SEEDBYTES];
    uint8_t eseed[HKEM_ENCAPS_SEEDBYTES];
    uint8_t ct[HKEM_CIPHERTEXTBYTES];
    uint8_t ss[HKEM_SHAREDSECRETBYTES];
    uint8_t ref[HKEM_PUBLICKEYBYTES]; /* The largest buffer as reference */
    memset(ref, 0xAA, HKEM_PUBLICKEYBYTES);

    /* keygen: pk NULL */
    memset(sk, 0xAA, sizeof(sk));
    if ((hkem_keygen(NULL, sk) != HKEM_ERR_ARG)
        || (memcmp(sk, ref, sizeof(sk)) != 0)) {
        (void)fprintf(stderr, "keygen: pk NULL, failed\n");
        ++fails;
    }

    /* keygen: sk NULL */
    memset(pk, 0xAA, sizeof(pk));
    if ((hkem_keygen(pk, NULL) != HKEM_ERR_ARG)
        || (memcmp(pk, ref, sizeof(pk)) != 0)) {
        (void)fprintf(stderr, "keygen: sk NULL, failed\n");
        ++fails;
    }

    /* keygen_derand: pk NULL */
    memset(sk, 0xAA, sizeof(sk));
    memset(seed, 0xAA, sizeof(seed));
    if ((hkem_keygen_derand(NULL, sk, seed) != HKEM_ERR_ARG)
        || (memcmp(sk, ref, sizeof(sk)) != 0)
        || (memcmp(seed, ref, sizeof(seed)) != 0)) {
        (void)fprintf(stderr, "keygen_derand: pk NULL, failed\n");
        ++fails;
    }

    /* keygen_derand: sk NULL */
    memset(pk, 0xAA, sizeof(pk));
    memset(seed, 0xAA, sizeof(seed));
    if ((hkem_keygen_derand(pk, NULL, seed) != HKEM_ERR_ARG)
        || (memcmp(pk, ref, sizeof(pk)) != 0)
        || (memcmp(seed, ref, sizeof(seed)) != 0)) {
        (void)fprintf(stderr, "keygen_derand: sk NULL, failed\n");
        ++fails;
    }

    /* keygen_derand: seed NULL */
    memset(pk, 0xAA, sizeof(pk));
    memset(sk, 0xAA, sizeof(sk));
    if ((hkem_keygen_derand(pk, sk, NULL) != HKEM_ERR_ARG)
        || (memcmp(pk, ref, sizeof(pk)) != 0)
        || (memcmp(sk, ref, sizeof(sk)) != 0)) {
        (void)fprintf(stderr, "keygen_derand: seed NULL, failed\n");
        ++fails;
    }

    /* encaps: ct NULL */
    memset(ss, 0xAA, sizeof(ss));
    memset(pk, 0xAA, sizeof(pk));
    if ((hkem_encaps(NULL, ss, pk) != HKEM_ERR_ARG)
        || (memcmp(ss, ref, sizeof(ss)) != 0)
        || (memcmp(pk, ref, sizeof(pk)) != 0)) {
        (void)fprintf(stderr, "encaps: ct NULL, failed\n");
        ++fails;
    }

    /* encaps: ss NULL */
    memset(ct, 0xAA, sizeof(ct));
    memset(pk, 0xAA, sizeof(pk));
    if ((hkem_encaps(ct, NULL, pk) != HKEM_ERR_ARG)
        || (memcmp(ct, ref, sizeof(ct)) != 0)
        || (memcmp(pk, ref, sizeof(pk)) != 0)) {
        (void)fprintf(stderr, "encaps: ss NULL, failed\n");
        ++fails;
    }

    /* encaps: pk NULL */
    memset(ct, 0xAA, sizeof(ct));
    memset(ss, 0xAA, sizeof(ss));
    if ((hkem_encaps(ct, ss, NULL) != HKEM_ERR_ARG)
        || (memcmp(ct, ref, sizeof(ct)) != 0)
        || (memcmp(ss, ref, sizeof(ss)) != 0)) {
        (void)fprintf(stderr, "encaps: pk NULL, failed\n");
        ++fails;
    }

    /* encaps_derand: ct NULL */
    memset(ss, 0xAA, sizeof(ss));
    memset(pk, 0xAA, sizeof(pk));
    memset(eseed, 0xAA, sizeof(eseed));
    if ((hkem_encaps_derand(NULL, ss, pk, eseed) != HKEM_ERR_ARG)
        || (memcmp(ss, ref, sizeof(ss)) != 0)
        || (memcmp(pk, ref, sizeof(pk)) != 0)
        || (memcmp(eseed, ref, sizeof(eseed)) != 0)) {
        (void)fprintf(stderr, "encaps_derand: ct NULL, failed\n");
        ++fails;
    }

    /* encaps_derand: ss NULL */
    memset(ct, 0xAA, sizeof(ct));
    memset(pk, 0xAA, sizeof(pk));
    memset(eseed, 0xAA, sizeof(eseed));
    if ((hkem_encaps_derand(ct, NULL, pk, eseed) != HKEM_ERR_ARG)
        || (memcmp(ct, ref, sizeof(ct)) != 0)
        || (memcmp(pk, ref, sizeof(pk)) != 0)
        || (memcmp(eseed, ref, sizeof(eseed)) != 0)) {
        (void)fprintf(stderr, "encaps_derand: ss NULL, failed\n");
        ++fails;
    }

    /* encaps_derand: pk NULL */
    memset(ct, 0xAA, sizeof(ct));
    memset(ss, 0xAA, sizeof(ss));
    memset(eseed, 0xAA, sizeof(eseed));
    if ((hkem_encaps_derand(ct, ss, NULL, eseed) != HKEM_ERR_ARG)
        || (memcmp(ct, ref, sizeof(ct)) != 0)
        || (memcmp(ss, ref, sizeof(ss)) != 0)
        || (memcmp(eseed, ref, sizeof(eseed)) != 0)) {
        (void)fprintf(stderr, "encaps_derand: pk NULL, failed\n");
        ++fails;
    }

    /* encaps_derand: eseed NULL */
    memset(ct, 0xAA, sizeof(ct));
    memset(ss, 0xAA, sizeof(ss));
    memset(pk, 0xAA, sizeof(pk));
    if ((hkem_encaps_derand(ct, ss, pk, NULL) != HKEM_ERR_ARG)
        || (memcmp(ct, ref, sizeof(ct)) != 0)
        || (memcmp(ss, ref, sizeof(ss)) != 0)
        || (memcmp(pk, ref, sizeof(pk)) != 0)) {
        (void)fprintf(stderr, "encaps_derand: eseed NULL, failed\n");
        ++fails;
    }

    /* decaps: ss NULL */
    memset(ct, 0xAA, sizeof(ct));
    memset(sk, 0xAA, sizeof(sk));
    if ((hkem_decaps(NULL, ct, sk) != HKEM_ERR_ARG)
        || (memcmp(ct, ref, sizeof(ct)) != 0)
        || (memcmp(sk, ref, sizeof(sk)) != 0)) {
        (void)fprintf(stderr, "decaps: ss NULL, failed\n");
        ++fails;
    }

    /* decaps: ct NULL */
    memset(ss, 0xAA, sizeof(ss));
    memset(sk, 0xAA, sizeof(sk));
    if ((hkem_decaps(ss, NULL, sk) != HKEM_ERR_ARG)
        || (memcmp(ss, ref, sizeof(ss)) != 0)
        || (memcmp(sk, ref, sizeof(sk)) != 0)) {
        (void)fprintf(stderr, "decaps: ct NULL, failed\n");
        ++fails;
    }

    /* decaps: sk NULL */
    memset(ss, 0xAA, sizeof(ss));
    memset(ct, 0xAA, sizeof(ct));
    if ((hkem_decaps(ss, ct, NULL) != HKEM_ERR_ARG)
        || (memcmp(ss, ref, sizeof(ss)) != 0)
        || (memcmp(ct, ref, sizeof(ct)) != 0)) {
        (void)fprintf(stderr, "decaps: sk NULL, failed\n");
        ++fails;
    }

    /* Summary */
    if (fails != 0) {
        (void)fprintf(stderr, "failed in %d out of 15\n", fails);
    } else {
        rc = EXIT_SUCCESS;
    }

    return rc;
}
