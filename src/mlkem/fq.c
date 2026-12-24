/*
 * fq.c
 *
 * Implements arithmetic operations on unsigned integers over field q, where
 * q is the HKC_MLKEM_Q.
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include "fq.h"
#include "params.h"

#define HKC_MLKEM_BARRETT_SHIFT 32U
#define HKC_MLKEM_BARRETT_M     1290167U

_Static_assert(HKC_MLKEM_BARRETT_M == (((uint64_t)1U << HKC_MLKEM_BARRETT_SHIFT)
                                        / HKC_MLKEM_Q), "Barrett m");

/* Conditionally subtract q: [0, 2q) -> [0, q) */
static uint16_t fq_csubq(uint32_t r);

/*
 * Barrett reduction: [0, 2^32) -> [0, q)
 *
 *   m = floor(2^32 / q) = 1290167
 *   t = floor(r * m / 2^32)          estimate of floor(r / q)
 *   x = r - t * q                    in [0, 2q)
 *   return csubq(x)                  in [0, q)
 *
 * Bounds:
 *   m <= 2^32 / q          =>  t <= r / q       =>  x >= 0 (no wrap)
 *   m >  2^32 / q - 1      =>  t >  r / q - r / 2^32 - 1
 *   r <  2^32              =>  t >  r / q - 2   =>  x <  2q
 *
 * The 64-bit product r * m < 2^32 * 2^21 cannot overflow.
 */
static uint16_t fq_barrett(uint32_t r);

uint16_t hkc_mlkem_fq_add(uint16_t a, uint16_t b)
{
    uint32_t r = (uint32_t)a + (uint32_t)b;
    return fq_csubq(r);
}

uint16_t hkc_mlkem_fq_sub(uint16_t a, uint16_t b)
{
    uint32_t r = ((uint32_t)a + HKC_MLKEM_Q) - (uint32_t)b;
    return fq_csubq(r);
}

uint16_t hkc_mlkem_fq_mul(uint16_t a, uint16_t b)
{
    uint32_t r = (uint32_t)a * (uint32_t)b;
    return fq_barrett(r);
}

static uint16_t fq_csubq(uint32_t r)
{
    uint32_t t = r - HKC_MLKEM_Q;   /* underflow if r < q */
    uint32_t mask = 0U - (t >> 31); /* 0xFFFFFFFF if underflowed, else 0 */

    /* DV-06 */
    /* cppcheck-suppress misra-c2012-17.3 */
    HKC_MLKEM_CTBARRIER(mask);
    t += mask & HKC_MLKEM_Q;        /* add q back only on underflow */
    return (uint16_t)t;
}

static uint16_t fq_barrett(uint32_t r)
{
    uint32_t t = (uint32_t)(((uint64_t)r * HKC_MLKEM_BARRETT_M)
                  >> HKC_MLKEM_BARRETT_SHIFT);
    uint32_t x = r - (t * HKC_MLKEM_Q);
    return fq_csubq(x);
}
