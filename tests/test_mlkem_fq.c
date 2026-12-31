/*
 * test_mlkem_fq.c
 *
 * Tests the fq arithmetic.
 * Returns 0 on pass, 1 on any failure (read by ctest).
 *
 * Verifies: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stdio.h>
#include <inttypes.h>
#include "fq.h"
#include "params.h"

int main(void)
{
    int rc = 0;
    for (uint32_t a = 0U; (rc == 0) && (a < HKC_MLKEM_Q); ++a) {
        for (uint32_t b = 0U; (rc == 0) && (b < HKC_MLKEM_Q); ++b) {

            /* Check addition */
            uint16_t x = hkc_mlkem_fq_add((uint16_t)a, (uint16_t)b);
            uint32_t y = (a + b) % HKC_MLKEM_Q;
            if ((uint32_t)x != y) {
                rc = 1;
                (void)fprintf(stderr, "fq_add(%" PRIu32 ", %" PRIu32 "): got %"
                        PRIu32 ", expected %" PRIu32 "\n",
                        a, b, (uint32_t)x, y);
            }

            /* Check subtraction */
            x = hkc_mlkem_fq_sub((uint16_t)a, (uint16_t)b);
            y = ((a + HKC_MLKEM_Q) - b) % HKC_MLKEM_Q;
            if ((uint32_t)x != y) {
                rc = 1;
                (void)fprintf(stderr, "fq_sub(%" PRIu32 ", %" PRIu32 "): got %"
                        PRIu32 ", expected %" PRIu32 "\n",
                        a, b, (uint32_t)x, y);
            }

            /* Check multiplication */
            x = hkc_mlkem_fq_mul((uint16_t)a, (uint16_t)b);
            y = (a * b) % HKC_MLKEM_Q;
            if ((uint32_t)x != y) {
                rc = 1;
                (void)fprintf(stderr, "fq_mul(%" PRIu32 ", %" PRIu32 "): got %"
                        PRIu32 ", expected %" PRIu32 "\n",
                        a, b, (uint32_t)x, y);
            }
        }
    }

    /* Check conditional subtraction */
    for (uint32_t r = 0U; (rc == 0) && (r < (2U * HKC_MLKEM_Q)); r++) {
        uint16_t x = hkc_mlkem_fq_csubq(r);
        uint32_t y = r % HKC_MLKEM_Q;
        if ((uint32_t)x != y) {
            rc = 1;
            (void)fprintf(stderr, "fq_csubq(%" PRIu32 "): got %"
                PRIu32 ", expected %" PRIu32 "\n",
                r, (uint32_t)x, y);
        }
    }

    return rc;
}
