/*
 * test_util.h
 *
 * Shared helpers for the ML-KEM-768 tests: KEM setup with size checks
 * and buffer allocation with error reporting.
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <oqs/oqs.h>

OQS_KEM *kem_768_new(void);
uint8_t *test_alloc(size_t size, const char *name);

#endif /* TEST_UTIL_H */
