/*
 * keccak.h
 *
 * Keccak-f[1600] permutation as defined in FIPS 202, Section 3.
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#ifndef HKC_MLKEM_KECCAK_H
#define HKC_MLKEM_KECCAK_H

#include <stdint.h>

#define HKC_MLKEM_KECCAK_LANES 25U

/* Expecting a valid st pointer to 25 lanes */
void hkc_mlkem_keccakf1600(uint64_t st[HKC_MLKEM_KECCAK_LANES]);

#endif /* HKC_MLKEM_KECCAK_H */
