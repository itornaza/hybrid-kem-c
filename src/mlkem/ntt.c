/*
 * ntt.c
 *
 * ML-KEM-768 NTT, inverse NTT and NTT-domain multiplication implementations
 * as defined in FIPS 203.
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include "ntt.h"
#include "params.h"
#include "fq.h"

#define HKC_MLKEM_NTT_ROOTS (HKC_MLKEM_N / 2U)
#define HKC_MLKEM_NTT_INV_SCALE 3303U

static const uint16_t zetas[] = {
    1,      1729,   2580,   3289,   2642,   630,    1897,   848,
    1062,   1919,   193,    797,    2786,   3260,   569,    1746,
    296,    2447,   1339,   1476,   3046,   56,     2240,   1333,
    1426,   2094,   535,    2882,   2393,   2879,   1974,   821,
    289,    331,    3253,   1756,   1197,   2304,   2277,   2055,
    650,    1977,   2513,   632,    2865,   33,     1320,   1915,
    2319,   1435,   807,    452,    1438,   2868,   1534,   2402,
    2647,   2617,   1481,   648,    2474,   3110,   1227,   910,
    17,     2761,   583,    2649,   1637,   723,    2288,   1100,
    1409,   2662,   3281,   233,    756,    2156,   3015,   3050,
    1703,   1651,   2789,   1789,   1847,   952,    1461,   2687,
    939,    2308,   2437,   2388,   733,    2337,   268,    641,
    1584,   2298,   2037,   3220,   375,    2549,   2090,   1645,
    1063,   319,    2773,   757,    2099,   561,    2466,   2594,
    2804,   1092,   403,    1026,   1143,   2150,   2775,   886,
    1722,   1212,   1874,   1029,   2110,   2935,   885,    2154
};

_Static_assert(sizeof(zetas) / sizeof(zetas[0]) == HKC_MLKEM_NTT_ROOTS,
               "zetas must have N/2 entries");

/* Algorithm 12 */
static void basecase_mul(uint16_t c[2], const uint16_t a[2],
                         const uint16_t b[2], uint16_t gamma);

void hkc_mlkem_ntt(uint16_t f[HKC_MLKEM_N])
{
    uint32_t i = 1U;
    for (uint32_t len = HKC_MLKEM_N / 2U; len >= 2U; len /= 2U) {
        for (uint32_t start = 0U; start < HKC_MLKEM_N; start += (2U * len)) {
            uint16_t zeta = zetas[i];
            ++i;
            for (uint32_t j = start; j < (start + len); j++) {
                uint16_t t = hkc_mlkem_fq_mul(zeta, f[j + len]);
                f[j + len] = hkc_mlkem_fq_sub(f[j], t);
                f[j] = hkc_mlkem_fq_add(f[j], t);
            }
        }
    }
}

void hkc_mlkem_ntt_inv(uint16_t f[HKC_MLKEM_N])
{
    uint32_t i = HKC_MLKEM_NTT_ROOTS - 1U;
    for (uint32_t len = 2U; len <= (HKC_MLKEM_N / 2U); len *= 2U) {
        for (uint32_t start = 0U; start < HKC_MLKEM_N; start += (2U * len)) {
            uint16_t zeta = zetas[i];
            --i;
            for (uint32_t j = start; j < (start + len); j++) {
                uint16_t t = f[j];
                f[j] = hkc_mlkem_fq_add(t, f[j + len]);
                f[j + len] = hkc_mlkem_fq_mul(
                             zeta, hkc_mlkem_fq_sub(f[j + len], t));
            }
        }
    }
    for (uint32_t k = 0U; k < HKC_MLKEM_N; k++) {
        f[k] = hkc_mlkem_fq_mul(f[k], HKC_MLKEM_NTT_INV_SCALE);
    }
}

void hkc_mlkem_ntt_mul(uint16_t h[HKC_MLKEM_N],
                       const uint16_t f[HKC_MLKEM_N],
                       const uint16_t g[HKC_MLKEM_N])
{
    static const uint16_t gammas[] = {
        17,     3312,   2761,   568,    583,    2746,   2649,   680,
        1637,   1692,   723,    2606,   2288,   1041,   1100,   2229,
        1409,   1920,   2662,   667,    3281,   48,     233,    3096,
        756,    2573,   2156,   1173,   3015,   314,    3050,   279,
        1703,   1626,   1651,   1678,   2789,   540,    1789,   1540,
        1847,   1482,   952,    2377,   1461,   1868,   2687,   642,
        939,    2390,   2308,   1021,   2437,   892,    2388,   941,
        733,    2596,   2337,   992,    268,    3061,   641,    2688,
        1584,   1745,   2298,   1031,   2037,   1292,   3220,   109,
        375,    2954,   2549,   780,    2090,   1239,   1645,   1684,
        1063,   2266,   319,    3010,   2773,   556,    757,    2572,
        2099,   1230,   561,    2768,   2466,   863,    2594,   735,
        2804,   525,    1092,   2237,   403,    2926,   1026,   2303,
        1143,   2186,   2150,   1179,   2775,   554,    886,    2443,
        1722,   1607,   1212,   2117,   1874,   1455,   1029,   2300,
        2110,   1219,   2935,   394,    885,    2444,   2154,   1175
    };

    _Static_assert(sizeof(gammas) / sizeof(gammas[0]) == HKC_MLKEM_NTT_ROOTS,
               "gammas must have N/2 entries");

    for (uint32_t i = 0U; i < HKC_MLKEM_NTT_ROOTS; i++) {
        basecase_mul(&h[2U * i], &f[2U * i], &g[2U * i], gammas[i]);
    }
}

static void basecase_mul(uint16_t c[2], const uint16_t a[2],
                         const uint16_t b[2], uint16_t gamma)
{
    uint16_t c0 = hkc_mlkem_fq_add(hkc_mlkem_fq_mul(a[0], b[0]),
                                  hkc_mlkem_fq_mul(
                                  hkc_mlkem_fq_mul(a[1], b[1]), gamma));
    uint16_t c1 = hkc_mlkem_fq_add(hkc_mlkem_fq_mul(a[0], b[1]),
                                  hkc_mlkem_fq_mul(a[1], b[0]));
    c[0] = c0;
    c[1] = c1;
}
