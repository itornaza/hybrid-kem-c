/*
 * sample.c
 *
 * ML-KEM-768 SampleNTT and SamplePolyCBD implementations as defined in
 * FIPS 203.
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include "sample.h"

void hkc_mlkem_sample_ntt(uint16_t a[HKC_MLKEM_N],
                          const uint8_t b[HKC_MLKEM_SAMPLE_NTT_BYTES])
{
    (void)a;
    (void)b;
}

void hkc_mlkem_sample_cbd(uint16_t f[HKC_MLKEM_N],
                          const uint8_t b[HKC_MLKEM_CBD_BYTES])
{
    (void)f;
    (void)b;
}
