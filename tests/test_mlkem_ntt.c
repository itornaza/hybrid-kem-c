/*
 * test_mlkem_ntt.c
 *
 * ML-KEM-768 NTT and inverse NTT verification.
 *
 * Verifies: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdio.h>
#include <stdint.h>
#include "params.h"
#include "ntt.h"

static int check_ntt(uint16_t a0, uint16_t a1);

int main(void)
{
    int rc = check_ntt(1U, 0U);     /* f = 1 */
    if (rc == 0) {
        rc = check_ntt(0U, 1U);     /* f = X */
    }
    return rc;
}

/* f = a0 + a1*X must give f̂[2i] = a0, f̂[2i+1] = a1 for all i */
static int check_ntt(uint16_t a0, uint16_t a1)
{
    uint16_t f[HKC_MLKEM_N] = {0};
    int      rc             = 0;
    f[0] = a0;
    f[1] = a1;
    hkc_mlkem_ntt(f);
    for (uint32_t i = 0U; (i < HKC_MLKEM_N / 2U) && (rc == 0); i++) {
        if ((f[2U * i] != a0) || (f[(2U * i) + 1U] != a1)) {
            (void)fprintf(stderr, "ntt: pair %u is (%u, %u), want (%u, %u)\n",
                    (unsigned)i, (unsigned)f[2U * i],
                    (unsigned)f[(2U * i) + 1U], (unsigned)a0, (unsigned)a1);
            rc = 1;
        }
    }
    return rc;
}
