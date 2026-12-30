/*
 * test_mlkem_convert.c
 *
 * ML-KEM-768 Convert between bits and bytes verification.
 *
 * Verifies: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <string.h>
#include <stddef.h>
#include <stdio.h>
#include "convert.h"

static int test_get_bit_known(void);
static int test_get_bit_spec(void);
static int test_set_bit_spec(void);

int main(void)
{
    int rc = test_get_bit_known();
    if (rc != 0) {
        (void)fprintf(stderr, "test_convert with known bit, fail\n");
    }
    if (rc == 0) {
        rc = test_get_bit_spec();
        if (rc != 0) {
            (void)fprintf(stderr, "test_convert get bit, fail\n");
        }
    }
    if (rc == 0) {
        rc = test_set_bit_spec();
        if (rc != 0) {
            (void)fprintf(stderr, "test_convert set bit, fail\n");
        }
    }

    return rc;
}

static int test_get_bit_known(void)
{
    int           rc = 0;
    const uint8_t b[] = {0xB4U, 0x01U};
    uint8_t       got[16];
    const uint8_t expected[16] = {0, 0, 1, 0, 1, 1, 0, 1,
                                  1, 0, 0, 0, 0, 0, 0, 0};
    for (size_t k = 0; k < sizeof(got); k++) {
        got[k] = hkc_mlkem_get_bit(b, k);
    }
    rc = (memcmp(got, expected, sizeof(expected)) != 0) ? 1 : 0;

    return rc;
}

static int test_get_bit_spec(void)
{
    int rc = 0;
    for (unsigned int c = 0U; (rc == 0) && (c < 256U); c++) {
        uint8_t      byte = (uint8_t)c;
        unsigned int cc = c;    /* C in Algorithm 4 */
        for (size_t j = 0U; (rc == 0) && (j < 8U); j++) {
            uint8_t got = hkc_mlkem_get_bit(&byte, j);

            /* Calculation as performed in Algorithm 4 */
            unsigned int spec = cc % 2U;
            cc /= 2U;
            if (got != spec) {
                rc = 1;
                (void)fprintf(stderr, "get_bit c=%u j=%zu got=%u spec=%u\n",
                              c, j, (unsigned int)got, spec);
            }
        }
    }

    return rc;
}

static int test_set_bit_spec(void)
{
    int rc = 0;
    for (unsigned int c = 0U; (rc == 0) && (c < 256U); c++) {
        uint8_t      out = 0U;  /* byte, built in local function */
        unsigned int spec = 0U; /* byte, built as in Algorithm 3 */
        unsigned int cc = c;    /* c, divided down to its bits */
        for (size_t j = 0U; (rc == 0) && (j < 8U); j++) {
            /* Next LSB of cc */
            uint8_t bit = (uint8_t)(cc % 2U);
            hkc_mlkem_set_bit(&out, j, bit);

            /* Calculation as performed in Algorithm 3 */
            spec += bit * (1U << j);
            cc /= 2U;
        }
        if ((out != spec) || (out != c)) {
            rc = 1;
            (void)fprintf(stderr, "set_bit c=%u out=%u spec=%u\n",
                          c, (unsigned int)out, spec);
        }
    }

    return rc;
}
