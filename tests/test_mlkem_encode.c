/*
 * test_mlkem_encode.c
 *
 * ML-KEM-768 Encode and decode verification.
 *
 * Verifies: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "encode.h"
#include "params.h"

int test_encode_known(void);
int test_round_trip(void);
int test_decode_reduces(void);

int main(void)
{
    int rc = 0;
    rc = test_encode_known();
    if (rc == 0) {
        rc = test_round_trip();
    }
    if (rc == 0) {
        rc = test_decode_reduces();
    }

    return rc;
}

int test_encode_known(void)
{
    int          rc = 0;
    unsigned int d = 12U;
    uint8_t      b[HKC_MLKEM_ENCODE_BYTES(12U)];
    uint8_t      expect[HKC_MLKEM_ENCODE_BYTES(12U)] = {0xBCU, 0x3AU, 0x12U};
    uint16_t     f[HKC_MLKEM_N] = {0};
    f[0] = 0xABCU;
    f[1] = 0x123U;

    hkc_mlkem_byte_encode(b, f, d);
    for (size_t i = 0U; i < HKC_MLKEM_ENCODE_BYTES(12U); i++) {
        if (b[i] != expect[i]) {
            (void)fprintf(stderr, "encode_known b[%zu] = 0x%02X, fail\n",
                          i, (unsigned int)b[i]);
            rc = 1;
        }
    }

    return rc;
}

int test_round_trip(void)
{
    int      rc = 0;
    uint16_t f[HKC_MLKEM_N] = {0};
    uint16_t g[HKC_MLKEM_N] = {0};
    uint8_t  b[HKC_MLKEM_ENCODE_BYTES(12U)]; /* Sizing for the largest case */
    for (unsigned int d = 1U; d <= 12U; d++) {
        uint16_t m = (d == 12U) ? (uint16_t)HKC_MLKEM_Q : (uint16_t)(1U << d);
        for (size_t i = 0U; i < HKC_MLKEM_N; i++) {
            f[i] = (uint16_t)((i * 37U + d) % m);
        }
        f[HKC_MLKEM_N - 1U] = (uint16_t)(m - 1U); /* Always hit max value*/

        /* Encode f and decode to g */
        hkc_mlkem_byte_encode(b, f, d);
        hkc_mlkem_byte_decode(g, b, d);

        /* Compare original f with decoded result in g */
        if (memcmp(f, g, sizeof(f)) != 0) {
            rc = 1;
            (void)fprintf(stderr, "round_trip d = %u mismatch f and g, "
                          "fail\n", d);
        }
    }

    return rc;
}

int test_decode_reduces(void)
{
    int            rc = 0;
    unsigned int   d = 12U;
    uint16_t       f[HKC_MLKEM_N] = {0};
    uint8_t        b[HKC_MLKEM_ENCODE_BYTES(12U)] = {0};
    uint8_t        b_encode[HKC_MLKEM_ENCODE_BYTES(12U)] = {0};

    /* Expected values */
    const uint16_t f0_expected = 0x2FEU; /* 0xFFF % Q = 0x2FE */
    const uint8_t  b0_expected = 0xFEU;
    const uint8_t  b1_expected = 0x02U;

    /* Input values for the initial decode */
    b[0] = 0xFFU;
    b[1] = 0x0FU;

    hkc_mlkem_byte_decode(f, b, d);
    if (f[0] != f0_expected) {
        (void)fprintf(stderr, "decode_reduces f[0] = [%u] expected %u, "
                      "fail\n", (unsigned int)f[0], (unsigned int)f0_expected);
        rc = 1;
    }
    for (size_t i = 1U; i < HKC_MLKEM_N; i++) {
        if (f[i] != 0U) {
            (void)fprintf(stderr, "decode_reduces mismatch in f[%zu]\n", i);
            rc = 1;
        }
    }

    /* Re-encoding 0x2FE gives now 0xFE, 0x02 which are different from the
     * original 0xFF and 0x0F */
    hkc_mlkem_byte_encode(b_encode, f, d);
    if (memcmp(b, b_encode, sizeof(b)) == 0) {
        (void)fprintf(stderr, "decode_reduces, re-encoding should have "
                      "failed\n");
        rc = 1;
    }
    if ((b_encode[0] != b0_expected) || (b_encode[1] != b1_expected)) {
        (void)fprintf(stderr, "decode_reduces, re-encoding mismatch on b[0] "
                      "or b[1], got %u and %u, fail\n",
                      (unsigned int)b_encode[0], (unsigned int)b_encode[1]);
        rc = 1;
    }

    return rc;
}
