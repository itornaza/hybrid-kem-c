/*
 * hkem.h
 *
 * A small X-Wing API that implements hybrid KEM using OpenSSL 3.5 (X25519,
 * SHA-3) and liboqs (ML-KEM-768).
 * All functions return HKEM_OK (0) on success or a negative HKEM_ERR_* code.
 *
 * Implements: FR-05, FR-08, FR-09, IF-01, IF-02, IF-03
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#ifndef HKEM_H
#define HKEM_H

#include <stdint.h>

#define HKEM_PUBLICKEYBYTES     1216U
#define HKEM_SECRETKEYBYTES       32U
#define HKEM_CIPHERTEXTBYTES    1120U
#define HKEM_SHAREDSECRETBYTES    32U
#define HKEM_KEYGEN_SEEDBYTES     32U
#define HKEM_ENCAPS_SEEDBYTES     64U

#define HKEM_OK            0
#define HKEM_ERR_RNG     (-1)
#define HKEM_ERR_MLKEM   (-2)
#define HKEM_ERR_X25519  (-3)
#define HKEM_ERR_HASH    (-4)
#define HKEM_ERR_ARG     (-5)

int hkem_keygen(uint8_t pk[HKEM_PUBLICKEYBYTES],
                uint8_t sk[HKEM_SECRETKEYBYTES]);

/*
 * sk is returned as a copy of seed (draft section 5.2.1).
 * sk and seed may be the same buffer or overlap (copied with memmove; IF-08).
 */
int hkem_keygen_derand(uint8_t pk[HKEM_PUBLICKEYBYTES],
                       uint8_t sk[HKEM_SECRETKEYBYTES],
                       const uint8_t seed[HKEM_KEYGEN_SEEDBYTES]);

/*
 * HKEM_ERR_MLKEM:  pk_M fails the FIPS 203 section 7.2 check.
 * HKEM_ERR_X25519: pk_X is a small-order point.
 */
int hkem_encaps(uint8_t ct[HKEM_CIPHERTEXTBYTES],
                uint8_t ss[HKEM_SHAREDSECRETBYTES],
                const uint8_t pk[HKEM_PUBLICKEYBYTES]);

int hkem_encaps_derand(uint8_t ct[HKEM_CIPHERTEXTBYTES],
                       uint8_t ss[HKEM_SHAREDSECRETBYTES],
                       const uint8_t pk[HKEM_PUBLICKEYBYTES],
                       const uint8_t eseed[HKEM_ENCAPS_SEEDBYTES]);

/*
 * Implicit rejection: a tampered ct_M returns HKEM_OK with a wrong ss.
 * HKEM_ERR_X25519:    ct_X is a small-order point.
 */
int hkem_decaps(uint8_t ss[HKEM_SHAREDSECRETBYTES],
                const uint8_t ct[HKEM_CIPHERTEXTBYTES],
                const uint8_t sk[HKEM_SECRETKEYBYTES]);

/* Sizes from X-wing draft section 5.1. */
_Static_assert(HKEM_PUBLICKEYBYTES == (1184U + 32U), "X-Wing pk size");
_Static_assert(HKEM_CIPHERTEXTBYTES == (1088U + 32U), "X-Wing ct size");
_Static_assert(HKEM_SECRETKEYBYTES == 32U, "X-Wing sk size");
_Static_assert(HKEM_SHAREDSECRETBYTES == 32U, "X-Wing ss size");
_Static_assert(HKEM_SECRETKEYBYTES == HKEM_KEYGEN_SEEDBYTES,
               "sk is a copy of seed");

#endif /* HKEM_H */
