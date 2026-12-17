/*
 * test_hkem_alias.c
 *
 * Aliased and overlapping sk/seed tests for hkem_keygen_derand.
 *
 * Verifies: IF-08
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "hkem.h"

#define OVERLAP_OFFSET 16U

int main(void)
{
    uint8_t seed[HKEM_SECRETKEYBYTES];
    uint8_t pk_ref[HKEM_PUBLICKEYBYTES];
    uint8_t sk_ref[HKEM_SECRETKEYBYTES];
    uint8_t pk_out[HKEM_PUBLICKEYBYTES];
    uint8_t buf[HKEM_SECRETKEYBYTES + OVERLAP_OFFSET];
    size_t  i;

    /* Initialise seed */
    for (i = 0U; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(i + 1U);
    }

    /* Reference non-aliased call */
    if (hkem_keygen_derand(pk_ref, sk_ref, seed) != HKEM_OK) {
        (void)fprintf(stderr, "FAIL: reference hkem_keygen_derand\n");
        return 1;
    }

    /* Case 1: exact aliasing (sk == seed) */
    memcpy(buf, seed, sizeof(seed));
    if (hkem_keygen_derand(pk_out, buf, buf) != HKEM_OK) {
        (void)fprintf(stderr, "FAIL: sk == seed returned error\n");
        return 1;
    }
    if ((memcmp(pk_out, pk_ref, sizeof(pk_ref)) != 0) ||
        (memcmp(buf, sk_ref, sizeof(sk_ref)) != 0)) {
        (void)fprintf(stderr, "FAIL: sk == seed output mismatch\n");
        return 1;
    }

    /* Case 2: partial overlap with sk > seed */
    memcpy(buf, seed, sizeof(seed));
    if (hkem_keygen_derand(pk_out, buf + OVERLAP_OFFSET, buf) != HKEM_OK) {
        (void)fprintf(stderr, "FAIL: sk > seed overlap returned error\n");
        return 1;
    }
    if ((memcmp(pk_out, pk_ref, sizeof(pk_ref)) != 0) ||
        (memcmp(buf + OVERLAP_OFFSET, sk_ref, sizeof(sk_ref)) != 0)) {
        (void)fprintf(stderr, "FAIL: sk > seed overlap output mismatch\n");
        return 1;
    }

    /* Case 3: partial overlap with sk < seed */
    memcpy(buf + OVERLAP_OFFSET, seed, sizeof(seed));
    if (hkem_keygen_derand(pk_out, buf, buf + OVERLAP_OFFSET) != HKEM_OK) {
        (void)fprintf(stderr, "FAIL: sk < seed overlap returned error\n");
        return 1;
    }
    if ((memcmp(pk_out, pk_ref, sizeof(pk_ref)) != 0) ||
        (memcmp(buf, sk_ref, sizeof(sk_ref)) != 0)) {
        (void)fprintf(stderr, "FAIL: sk < seed overlap output mismatch\n");
        return 1;
    }

    return 0;
}
