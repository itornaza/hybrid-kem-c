/*
 * mlkem.h
 *
 * An educational ML-KEM-768 implementation following FIPS 203 closely.
 * Written to be constant-time at the source level (branch-free, no
 * secret-dependent indexing or division), not verified (SEC-10 ctgrind still
 * to do), not for production.
 * All functions return HKC_MLKEM_OK (0) on success or a negative
 * HKC_MLKEM_ERR_* code.
 *
 * Implements: EDU-01, EDU-02
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#ifndef HKC_MLKEM_H
#define HKC_MLKEM_H

#include <stdint.h>

#define HKC_MLKEM_EKBYTES           1184U
#define HKC_MLKEM_DKBYTES           2400U
#define HKC_MLKEM_CTBYTES           1088U
#define HKC_MLKEM_SHAREDSECRETBYTES 32U
#define HKC_MLKEM_KEYGEN_SEEDBYTES  64U     /* d || z   FIPS 203 Alg 19 */
#define HKC_MLKEM_ENCAPS_SEEDBYTES  32U     /* m        FIPS 203 Alg 20 */
#define HKC_MLKEM_OK                0
#define HKC_MLKEM_ERR_RNG         (-1)
#define HKC_MLKEM_ERR_ARG         (-2)
#define HKC_MLKEM_ERR_EK          (-3)
#define HKC_MLKEM_ERR_DK          (-4)

int hkc_mlkem_keygen(uint8_t ek[HKC_MLKEM_EKBYTES],
                     uint8_t dk[HKC_MLKEM_DKBYTES]);

int hkc_mlkem_keygen_derand(uint8_t ek[HKC_MLKEM_EKBYTES],
                            uint8_t dk[HKC_MLKEM_DKBYTES],
                            const uint8_t seed[HKC_MLKEM_KEYGEN_SEEDBYTES]);

int hkc_mlkem_encaps(uint8_t ct[HKC_MLKEM_CTBYTES],
                     uint8_t ss[HKC_MLKEM_SHAREDSECRETBYTES],
                     const uint8_t ek[HKC_MLKEM_EKBYTES]);

int hkc_mlkem_encaps_derand(uint8_t ct[HKC_MLKEM_CTBYTES],
                            uint8_t ss[HKC_MLKEM_SHAREDSECRETBYTES],
                            const uint8_t ek[HKC_MLKEM_EKBYTES],
                            const uint8_t eseed[HKC_MLKEM_ENCAPS_SEEDBYTES]);

int hkc_mlkem_decaps(uint8_t ss[HKC_MLKEM_SHAREDSECRETBYTES],
                     const uint8_t ct[HKC_MLKEM_CTBYTES],
                     const uint8_t dk[HKC_MLKEM_DKBYTES]);

#endif /* HKC_MLKEM_H */
