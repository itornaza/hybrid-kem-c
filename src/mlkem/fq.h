/*
 * fq.h
 *
 * Defines arithmetic operations on unsigned integers over field q, where
 * q is the HKC_MLKEM_Q.
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#ifndef HKC_MLKEM_FQ_H
#define HKC_MLKEM_FQ_H

#include <stdint.h>

/* Add modulo q */
uint16_t hkc_mlkem_fq_add(uint16_t a, uint16_t b);

/* Subtract modulo q */
uint16_t hkc_mlkem_fq_sub(uint16_t a, uint16_t b);

/* Multiply modulo q */
uint16_t hkc_mlkem_fq_mul(uint16_t a, uint16_t b);

/* Conditionally subtract q: [0, 2q) -> [0, q), constant time */
uint16_t hkc_mlkem_fq_csubq(uint32_t r);

#endif /* HKC_MLKEM_FQ_H */
