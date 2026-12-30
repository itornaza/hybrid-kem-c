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
#include "encode.h"

void hkc_mlkem_byte_encode(uint8_t *b, const uint16_t f[HKC_MLKEM_N],
                           unsigned int d)
{
    (void)b;
    (void)f;
    (void)d;
}

void hkc_mlkem_byte_decode(uint16_t f[HKC_MLKEM_N], const uint8_t *b,
                           unsigned int d)
{
    (void)f;
    (void)b;
    (void)d;
}
