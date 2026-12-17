/*
 * bench_hkem.c
 *
 * Benchmark for hybrid-kem-c (X-Wing): median of 1000 runs.
 *
 * Verifies: PERF-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "hkem.h"

#define WARMUP_RUNS 100U
#define BENCH_RUNS  1000U

static uint64_t now_ns(void);
static int cmp_u64(const void *a, const void *b);
static double median_us(uint64_t samples[BENCH_RUNS]);

int main(void)
{
    uint8_t  pk[HKEM_PUBLICKEYBYTES];
    uint8_t  sk[HKEM_SECRETKEYBYTES];
    uint8_t  ct[HKEM_CIPHERTEXTBYTES];
    uint8_t  ss[HKEM_SHAREDSECRETBYTES];
    uint64_t samples[BENCH_RUNS];
    uint64_t t0;
    uint64_t t1;
    size_t   i;

    /* Warmup */
    for (i = 0U; i < WARMUP_RUNS; i++) {
        if (hkem_keygen(pk, sk) != HKEM_OK) {
            return EXIT_FAILURE;
        }
        if (hkem_encaps(ct, ss, pk) != HKEM_OK) {
            return EXIT_FAILURE;
        }
        if (hkem_decaps(ss, ct, sk) != HKEM_OK) {
            return EXIT_FAILURE;
        }
    }

    /* Keygen */
    for (i = 0U; i < BENCH_RUNS; i++) {
        t0 = now_ns();
        if (hkem_keygen(pk, sk) != HKEM_OK) {
            return EXIT_FAILURE;
        }
        t1 = now_ns();
        samples[i] = t1 - t0;
    }
    printf("hkem_keygen : %8.2f us (median of %u)\n",
           median_us(samples), BENCH_RUNS);

    /* Encaps */
    for (i = 0U; i < BENCH_RUNS; i++) {
        t0 = now_ns();
        if (hkem_encaps(ct, ss, pk) != HKEM_OK) {
            return EXIT_FAILURE;
        }
        t1 = now_ns();
        samples[i] = t1 - t0;
    }
    printf("hkem_encaps : %8.2f us (median of %u)\n",
           median_us(samples), BENCH_RUNS);

    /* Decaps */
    for (i = 0U; i < BENCH_RUNS; i++) {
        t0 = now_ns();
        if (hkem_decaps(ss, ct, sk) != HKEM_OK) {
            return EXIT_FAILURE;
        }
        t1 = now_ns();
        samples[i] = t1 - t0;
    }
    printf("hkem_decaps : %8.2f us (median of %u)\n",
           median_us(samples), BENCH_RUNS);

    return EXIT_SUCCESS;
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) != TIME_UTC) {
        abort();
    }

    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;

    return (va > vb) - (va < vb);
}

static double median_us(uint64_t samples[BENCH_RUNS])
{
    uint64_t mid;
    qsort(samples, BENCH_RUNS, sizeof(samples[0]), cmp_u64);
    mid = (samples[(BENCH_RUNS / 2U) - 1U] + samples[BENCH_RUNS / 2U]) / 2ULL;

    return (double)mid / 1000.0;
}

