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
#include "fq.h"

/* f = a0 + a1*X must give f̂[2i] = a0, f̂[2i+1] = a1 for all i */
static int check_ntt(uint16_t a0, uint16_t a1);

/* NTT^-1(NTT(f)) must return f */
static int check_roundtrip(void);

/* NTT^-1(NTT(f) * NTT(g)) must equal f*g mod (X^256 + 1, q) */
static int check_mul(void);

int main(void)
{
    int rc = check_ntt(1U, 0U);     /* f = 1 */
    if (rc == 0) {
        rc = check_ntt(0U, 1U);     /* f = X */
    }
    if (rc == 0) {
        rc = check_roundtrip();
    }
    if (rc == 0) {
        rc = check_mul();
    }

    return rc;
}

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
                          (unsigned)f[(2U * i) + 1U], (unsigned)a0,
                          (unsigned)a1);
            rc = 1;
        }
    }

    return rc;
}

static int check_roundtrip(void)
{
    uint16_t f[HKC_MLKEM_N];
    uint16_t g[HKC_MLKEM_N];
    int      rc = 0;
    for (uint32_t k = 0U; k < HKC_MLKEM_N; k++) {
        f[k] = (uint16_t)(((k * k) + (7U * k) + 1U) % HKC_MLKEM_Q);
        g[k] = f[k];
    }
    hkc_mlkem_ntt(g);
    hkc_mlkem_ntt_inv(g);
    for (uint32_t k = 0U; (k < HKC_MLKEM_N) && (rc == 0); k++) {
        if (g[k] != f[k]) {
            (void)fprintf(stderr, "roundtrip: f[%u] is %u, want %u\n",
                          (unsigned)k, (unsigned)g[k], (unsigned)f[k]);
            rc = 1;
        }
    }

    return rc;
}

static int check_mul(void)
{
    int      rc             = 0;
    uint16_t f[HKC_MLKEM_N];
    uint16_t g[HKC_MLKEM_N];
    uint16_t r[HKC_MLKEM_N] = {0};

    /* Set up f and g */
    for (uint32_t k = 0U; k < HKC_MLKEM_N; k++) {
        f[k] = (uint16_t)(((k * k) + (7U * k) + 1U) % HKC_MLKEM_Q);
        g[k] = (uint16_t)((((3U * k) + 5U) * (k + 11U)) % HKC_MLKEM_Q);
    }

    /* Schoolbook product, X^256 = -1 wraps with a minus sign */
    for (uint32_t a = 0U; a < HKC_MLKEM_N; a++) {
        for (uint32_t b = 0U; b < HKC_MLKEM_N; b++) {
            uint16_t p = hkc_mlkem_fq_mul(f[a], g[b]);
            uint32_t k = a + b;
            if (k < HKC_MLKEM_N) {
                r[k] = hkc_mlkem_fq_add(r[k], p);
            } else {
                r[k - HKC_MLKEM_N] = hkc_mlkem_fq_sub(r[k - HKC_MLKEM_N], p);
            }
        }
    }

    /* NTT product, in place (h == f) to cover aliasing */
    hkc_mlkem_ntt(f);
    hkc_mlkem_ntt(g);
    hkc_mlkem_ntt_mul(f, f, g);
    hkc_mlkem_ntt_inv(f);

    /* Compare NTT against Schoolbook */
    for (uint32_t k = 0U; (k < HKC_MLKEM_N) && (rc == 0); k++) {
        if (f[k] != r[k]) {
            (void)fprintf(stderr, "mul: h[%u] is %u, want %u\n",
                          (unsigned)k, (unsigned)f[k], (unsigned)r[k]);
            rc = 1;
        }
    }

    return rc;
}
