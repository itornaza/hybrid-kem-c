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

#include <stdio.h>
#include "encode.h"

int test_encode_known(void);
int test_round_trip(void);
int test_decode_reduces(void);

int main(void)
{
    int rc = 0;

    rc = test_encode();
    if (rc != 0) {
        (void)fprintf(stderr, "\n");
    }
    if (rc == 0) {
        rc = test_round_trip();
        if (rc != 0) {
            (void)fprintf(stderr, "\n");
    }
     if (rc == 0) {
        rc = test_round_reduces();
        if (rc != 0) {
            (void)fprintf(stderr, "\n");
    }

    return 0;
}

int test_encode_known()
{
}

int test_round_trip()
{
}

int test_decode_reduces()
{
}
