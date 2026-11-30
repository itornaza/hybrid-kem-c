/*
 * test_util.c
 *
 * Shared helpers for the ML-KEM-768 tests: KEM setup with size checks
 * and buffer allocation with error reporting.
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdio.h>
#include <stdlib.h>
#include "test_util.h"

OQS_KEM *kem_768_new(void)
{
    OQS_KEM *kem = NULL;

    /* Initialize OQS KEM */
    kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) {
        (void)fprintf(stderr, "OQS_KEM_new failed\n");
        return NULL;
    }

    /* Length checks */
    if ((kem->length_public_key    != 1184U) ||
        (kem->length_secret_key    != 2400U) ||
        (kem->length_ciphertext    != 1088U) ||
        (kem->length_shared_secret !=   32U)) {
        (void)fprintf(stderr, "unexpected ML-KEM-768 sizes\n");
        OQS_KEM_free(kem);
        return NULL;
    }

    return kem;
}

uint8_t *test_alloc(size_t size, const char *name)
{
    uint8_t *buf = malloc(size);
    if (buf == NULL) {
        (void)fprintf(stderr, "%s malloc failed\n", name);
    }
    return buf;
}
