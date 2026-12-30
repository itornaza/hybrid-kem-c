/*
 * encode.h
 *
 * ML-KEM-768 ByteEncode and ByteDecode specifications as defined in
 * FIPS 203.
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#ifndef HKC_MLKEM_ENCODE_H
#define HKC_MLKEM_ENCODE_H

#include <stdint.h>
#include "params.h"

#define HKC_MLKEM_ENCODE_BYTES(d)   (32U * (d))

/*
 * Algorithm 5
 * Expecting d in [1, 12], coefficients in [0, 2^d) for d < 12 or
 * [0, q) for d = 12, and valid pointers; b holds 32*d bytes
 */
void hkc_mlkem_byte_encode(uint8_t *b, const uint16_t f[HKC_MLKEM_N],
                           unsigned int d);

/*
 * Algorithm 6
 * Expecting d in [1, 12] and valid pointers; b holds 32*d bytes;
 * output coefficients in [0, 2^d) for d < 12 or [0, q) for d = 12
 */
void hkc_mlkem_byte_decode(uint16_t f[HKC_MLKEM_N], const uint8_t *b,
                           unsigned int d);

#endif /* HKC_MLKEM_ENCODE_H */
