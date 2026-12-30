/*
 * convert.h
 *
 * ML-KEM-768 BitsToBytes and BytesToBits implementations as defined in
 * FIPS 203.
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#ifndef HKC_MLKEM_CONVERT_H
#define HKC_MLKEM_CONVERT_H

#include <stdint.h>
#include <stddef.h>

/*
 * Algorithm 4 (BytesToBits), one bit at a time
 * Expecting a valid b pointer and i < 8 * (bytes in b);
 * returns bit i of b, least significant bit of each byte first
 */
static inline uint8_t hkc_mlkem_get_bit(const uint8_t *b, size_t i)
{
    return (uint8_t)((b[i >> 3] >> (i & 7U)) & 1U);
}

/*
 * Algorithm 3 (BitsToBytes), one bit at a time
 * Expecting a valid b pointer, i < 8 * (bytes in b), bit in {0, 1}
 * and b zeroed before the first call (bits are set with |=)
 */
static inline void hkc_mlkem_set_bit(uint8_t *b, size_t i, uint8_t bit)
{
    b[i >> 3] |= (uint8_t)((unsigned int)bit << (i & 7U));
}

#endif /* HKC_MLKEM_CONVERT_H */
