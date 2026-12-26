/*
 * ntt.h
 *
 * ML-KEM-768 NTT and inverse NTT specifications as defined in FIPS 203.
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
void hkc_mlkem_ntt_inv(void);

/* Algorithm 11 */
void hkc_mlkem_ntt_mul(void);

#endif /* HKC_MLKEM_NTT_H */
