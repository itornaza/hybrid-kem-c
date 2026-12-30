/*
 * sample.h
 *
 * ML-KEM-768 SampleNTT and SamplePolyCBD specifications as defined in
 * FIPS 203.
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#ifndef HKC_MLKEM_SAMPLE_H
#define HKC_MLKEM_SAMPLE_H

#include <stdint.h>
#include "params.h"

#define HKC_MLKEM_SAMPLE_NTT_BYTES  34U
#define HKC_MLKEM_CBD_BYTES        (64U * HKC_MLKEM_ETA1)

_Static_assert(HKC_MLKEM_ETA1 == HKC_MLKEM_ETA2, "single CBD eta");

/*
 * Algorithm 7
 * Expecting a valid 34-byte seed B and a valid a pointer;
 * output coefficients in [0, q)
 */
void hkc_mlkem_sample_ntt(uint16_t a[HKC_MLKEM_N],
                          const uint8_t b[HKC_MLKEM_SAMPLE_NTT_BYTES]);

/*
 * Algorithm 8
 * Expecting 64*eta bytes of PRF output and valid pointers;
 * output coefficients in [0, q)
 */
void hkc_mlkem_sample_cbd(uint16_t f[HKC_MLKEM_N],
                          const uint8_t b[HKC_MLKEM_CBD_BYTES]);

#endif /* HKC_MLKEM_SAMPLE_H */
