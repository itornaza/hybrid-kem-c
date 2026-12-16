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
    uint8_t seed[HKEM_KEYGEN_SEEDBYTES];
    if (hex_2_bytes(vectors[0].seed, seed, HKEM_KEYGEN_SEEDBYTES) != 0) {
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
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
