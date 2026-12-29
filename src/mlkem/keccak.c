/*
 * keccak.c
 *
 * Keccak-f[1600] permutation (FIPS 202, Section 3).
 *
 * C11 port of KeccakF() from Bitcoin Core src/crypto/sha3.cpp,
 * commit bdb8eadcdc193f398ebad83911d3297b5257e721.
 * Based on https://github.com/mjosaarinen/tiny_sha3/blob/master/sha3.c
 * by Markku-Juhani O. Saarinen <mjos@iki.fi>.
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2020-present The Bitcoin Core developers
 * Copyright (c) 2026 ion-
 *
 * SPDX-License-Identifier: MIT
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
 * LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
 * OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 */

#include <stdint.h>
#include "keccak.h"

#define HKC_MLKEM_KECCAK_ROUNDS 24U

static uint64_t hkc_rotl64(uint64_t x, uint32_t n);

void hkc_mlkem_keccakf1600(uint64_t st[HKC_MLKEM_KECCAK_LANES])
{
    static const uint64_t rndc[] = {
        UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
        UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
        UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
        UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
        UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
        UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
        UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
        UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
        UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
        UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
        UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
        UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)
    };
    _Static_assert(sizeof(rndc) / sizeof(rndc[0]) == HKC_MLKEM_KECCAK_ROUNDS,
                   "rndc must hold one constant per round");
    uint32_t round;

    for (round = 0U; round < HKC_MLKEM_KECCAK_ROUNDS; round++) {
        uint64_t bc0, bc1, bc2, bc3, bc4, t;

        /* Theta */
        bc0 = st[0U] ^ st[5U] ^ st[10U] ^ st[15U] ^ st[20U];
        bc1 = st[1U] ^ st[6U] ^ st[11U] ^ st[16U] ^ st[21U];
        bc2 = st[2U] ^ st[7U] ^ st[12U] ^ st[17U] ^ st[22U];
        bc3 = st[3U] ^ st[8U] ^ st[13U] ^ st[18U] ^ st[23U];
        bc4 = st[4U] ^ st[9U] ^ st[14U] ^ st[19U] ^ st[24U];
        t = bc4 ^ hkc_rotl64(bc1, 1U);
        st[0U] ^= t; st[5U] ^= t; st[10U] ^= t; st[15U] ^= t; st[20U] ^= t;
        t = bc0 ^ hkc_rotl64(bc2, 1U);
        st[1U] ^= t; st[6U] ^= t; st[11U] ^= t; st[16U] ^= t; st[21U] ^= t;
        t = bc1 ^ hkc_rotl64(bc3, 1U);
        st[2U] ^= t; st[7U] ^= t; st[12U] ^= t; st[17U] ^= t; st[22U] ^= t;
        t = bc2 ^ hkc_rotl64(bc4, 1U);
        st[3U] ^= t; st[8U] ^= t; st[13U] ^= t; st[18U] ^= t; st[23U] ^= t;
        t = bc3 ^ hkc_rotl64(bc0, 1U);
        st[4U] ^= t; st[9U] ^= t; st[14U] ^= t; st[19U] ^= t; st[24U] ^= t;

        /* Rho Pi */
        t = st[1U];
        bc0 = st[10U]; st[10U] = hkc_rotl64(t,  1U); t = bc0;
        bc0 = st[7U];  st[7U]  = hkc_rotl64(t,  3U); t = bc0;
        bc0 = st[11U]; st[11U] = hkc_rotl64(t,  6U); t = bc0;
        bc0 = st[17U]; st[17U] = hkc_rotl64(t, 10U); t = bc0;
        bc0 = st[18U]; st[18U] = hkc_rotl64(t, 15U); t = bc0;
        bc0 = st[3U];  st[3U]  = hkc_rotl64(t, 21U); t = bc0;
        bc0 = st[5U];  st[5U]  = hkc_rotl64(t, 28U); t = bc0;
        bc0 = st[16U]; st[16U] = hkc_rotl64(t, 36U); t = bc0;
        bc0 = st[8U];  st[8U]  = hkc_rotl64(t, 45U); t = bc0;
        bc0 = st[21U]; st[21U] = hkc_rotl64(t, 55U); t = bc0;
        bc0 = st[24U]; st[24U] = hkc_rotl64(t,  2U); t = bc0;
        bc0 = st[4U];  st[4U]  = hkc_rotl64(t, 14U); t = bc0;
        bc0 = st[15U]; st[15U] = hkc_rotl64(t, 27U); t = bc0;
        bc0 = st[23U]; st[23U] = hkc_rotl64(t, 41U); t = bc0;
        bc0 = st[19U]; st[19U] = hkc_rotl64(t, 56U); t = bc0;
        bc0 = st[13U]; st[13U] = hkc_rotl64(t,  8U); t = bc0;
        bc0 = st[12U]; st[12U] = hkc_rotl64(t, 25U); t = bc0;
        bc0 = st[2U];  st[2U]  = hkc_rotl64(t, 43U); t = bc0;
        bc0 = st[20U]; st[20U] = hkc_rotl64(t, 62U); t = bc0;
        bc0 = st[14U]; st[14U] = hkc_rotl64(t, 18U); t = bc0;
        bc0 = st[22U]; st[22U] = hkc_rotl64(t, 39U); t = bc0;
        bc0 = st[9U];  st[9U]  = hkc_rotl64(t, 61U); t = bc0;
        bc0 = st[6U];  st[6U]  = hkc_rotl64(t, 20U); t = bc0;
        st[1U] = hkc_rotl64(t, 44U);

        /* Chi Iota */
        bc0 = st[0U]; bc1 = st[1U]; bc2 = st[2U];
        bc3 = st[3U]; bc4 = st[4U];
        st[0U] = bc0 ^ (~bc1 & bc2) ^ rndc[round];
        st[1U] = bc1 ^ (~bc2 & bc3);
        st[2U] = bc2 ^ (~bc3 & bc4);
        st[3U] = bc3 ^ (~bc4 & bc0);
        st[4U] = bc4 ^ (~bc0 & bc1);
        bc0 = st[5U]; bc1 = st[6U]; bc2 = st[7U];
        bc3 = st[8U]; bc4 = st[9U];
        st[5U] = bc0 ^ (~bc1 & bc2);
        st[6U] = bc1 ^ (~bc2 & bc3);
        st[7U] = bc2 ^ (~bc3 & bc4);
        st[8U] = bc3 ^ (~bc4 & bc0);
        st[9U] = bc4 ^ (~bc0 & bc1);
        bc0 = st[10U]; bc1 = st[11U]; bc2 = st[12U];
        bc3 = st[13U]; bc4 = st[14U];
        st[10U] = bc0 ^ (~bc1 & bc2);
        st[11U] = bc1 ^ (~bc2 & bc3);
        st[12U] = bc2 ^ (~bc3 & bc4);
        st[13U] = bc3 ^ (~bc4 & bc0);
        st[14U] = bc4 ^ (~bc0 & bc1);
        bc0 = st[15U]; bc1 = st[16U]; bc2 = st[17U];
        bc3 = st[18U]; bc4 = st[19U];
        st[15U] = bc0 ^ (~bc1 & bc2);
        st[16U] = bc1 ^ (~bc2 & bc3);
        st[17U] = bc2 ^ (~bc3 & bc4);
        st[18U] = bc3 ^ (~bc4 & bc0);
        st[19U] = bc4 ^ (~bc0 & bc1);
        bc0 = st[20U]; bc1 = st[21U]; bc2 = st[22U];
        bc3 = st[23U]; bc4 = st[24U];
        st[20U] = bc0 ^ (~bc1 & bc2);
        st[21U] = bc1 ^ (~bc2 & bc3);
        st[22U] = bc2 ^ (~bc3 & bc4);
        st[23U] = bc3 ^ (~bc4 & bc0);
        st[24U] = bc4 ^ (~bc0 & bc1);
    } /* end for */
}

/* Rotate left; n must be in [1, 63] */
static uint64_t hkc_rotl64(uint64_t x, uint32_t n)
{
    return (x << n) | (x >> (64U - n));
}
