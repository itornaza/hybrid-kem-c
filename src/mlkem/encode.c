/*
 * encode.c
 *
 * ML-KEM-768 ByteEncode and ByteDecode implementations as defined in
 * FIPS 203.
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "fq.h"
#include "encode.h"
#include "convert.h"
#include "params.h"

void hkc_mlkem_byte_encode(uint8_t *b, const uint16_t f[HKC_MLKEM_N],
                           unsigned int d)
{
    (void)memset(b, 0, HKC_MLKEM_ENCODE_BYTES(d));
    for (size_t i = 0U; i < HKC_MLKEM_N; i++) {
        for (size_t j = 0U; j < d; j++) {
            uint8_t bit = (uint8_t)((f[i] >> j) & 1U);
            hkc_mlkem_set_bit(b, (i * d) + j, bit);
        }
    }
}

void hkc_mlkem_byte_decode(uint16_t f[HKC_MLKEM_N], const uint8_t *b,
                           unsigned int d)
{
    for (size_t i = 0U; i < HKC_MLKEM_N; i++) {
        uint32_t x = 0U;
        for (size_t j = 0U; j < d; j++) {
            x |= (uint32_t)hkc_mlkem_get_bit(b, (i * d) + j) << j;
        }
        /*
         * d < 12:
         * no reduction needed, d bits can't exceed 2^d - 1 anyway
         * d = 12:
         * x < 2^12 < 2q, so one conditional subtraction reduces mod q
         */
        if (d == 12U) {
            x = hkc_mlkem_fq_csubq(x);
        }
        f[i] = (uint16_t)x;
    }
}
