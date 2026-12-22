/*
 * params.h
 *
 * ML-KEM-768 parameters as defined in FIPS-203.
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#ifndef HKC_MLKEM_PARAMS_H
#define HKC_MLKEM_PARAMS_H

#include "mlkem.h"

#define HKC_MLKEM_N                 256U
#define HKC_MLKEM_Q                 3329U
#define HKC_MLKEM_K                 3U
#define HKC_MLKEM_ETA1              2U
#define HKC_MLKEM_ETA2              2U
#define HKC_MLKEM_DU                10U
#define HKC_MLKEM_DV                4U

_Static_assert(HKC_MLKEM_EKBYTES == ((384 * HKC_MLKEM_K) + 32), "ek size");
_Static_assert(HKC_MLKEM_DKBYTES == ((768 * HKC_MLKEM_K) + 96), "dk size");
_Static_assert(HKC_MLKEM_CTBYTES == (32 * ((HKC_MLKEM_DU * HKC_MLKEM_K) +
                HKC_MLKEM_DV)), "ct size");

#endif /* HKC_MLKEM_PARAMS_H */
