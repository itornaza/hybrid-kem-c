/*
 * ntt.h
 *
 * ML-KEM-768 NTT, inverse NTT and NTT-domain multiplication specifications
 * as defined in FIPS 203.
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#ifndef HKC_MLKEM_NTT_H
#define HKC_MLKEM_NTT_H

#include <stdint.h>
#include "params.h"

/* Algorithm 9 */
/* Expecting valid coefficients in [0, q) and a valid f pointer */
void hkc_mlkem_ntt(uint16_t f[HKC_MLKEM_N]);

/* Algorithm 10 */
/* Expecting valid coefficients in [0, q) and a valid f pointer */
void hkc_mlkem_ntt_inv(uint16_t f[HKC_MLKEM_N]);

/* Algorithm 11 */
/* Expecting valid coefficients in [0, q) and a valid h,f,g pointers;
 * h may be the same array as f or g*/
void hkc_mlkem_ntt_mul(uint16_t h[HKC_MLKEM_N],
                       const uint16_t f[HKC_MLKEM_N],
                       const uint16_t g[HKC_MLKEM_N]);

#endif /* HKC_MLKEM_NTT_H */
