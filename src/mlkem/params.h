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

#ifndef HKC_MLKEM_CTBARRIER
/* Beg compiler to avoid branching on a mask for optimisation */
/* cppcheck-suppress misra-c2012-17.3 */
#define HKC_MLKEM_CTBARRIER(x) __asm__ volatile("" : "+r"(x) : : "memory")
#endif /* HKC_MLKEM_CTBARRIER */

_Static_assert(HKC_MLKEM_EKBYTES == ((384U * HKC_MLKEM_K) + 32U), "ek size");
_Static_assert(HKC_MLKEM_DKBYTES == ((768U * HKC_MLKEM_K) + 96U), "dk size");
_Static_assert(HKC_MLKEM_CTBYTES == (32U * ((HKC_MLKEM_DU * HKC_MLKEM_K) +
                HKC_MLKEM_DV)), "ct size");

#endif /* HKC_MLKEM_PARAMS_H */
