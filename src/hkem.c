/*
 * hkem.c
 *
 * Implements the small X-Wing API defined in hkem.h
 * All functions return HKEM_OK (0) on success or a negative HKEM_ERR_* code.
 *
 * Implements: FR-05, FR-08, FR-09, SEC-02, SEC-03, SEC-08
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <string.h>
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include "hkem.h"

#define XWING_EXPANDED_BYTES 96U

int hkem_keygen(uint8_t pk[HKEM_PUBLICKEYBYTES],
                uint8_t sk[HKEM_SECRETKEYBYTES])
{
    int rc = HKEM_ERR_ARG;
    (void)pk;
    (void)sk;

    return rc;
}

int hkem_keygen_derand(uint8_t pk[HKEM_PUBLICKEYBYTES],
                       uint8_t sk[HKEM_SECRETKEYBYTES],
                       const uint8_t seed[HKEM_KEYGEN_SEEDBYTES])
{
    int rc = HKEM_OK;
    uint8_t expanded[XWING_EXPANDED_BYTES];
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();

    if (ctx == NULL) {
        rc = HKEM_ERR_HASH;
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestUpdate(ctx, seed, HKEM_KEYGEN_SEEDBYTES) != 1 ) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestFinalXOF(ctx, expanded, sizeof(expanded)) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }

    (void)pk;

    if (rc == HKEM_OK) {
        (void)memmove(sk, seed, HKEM_SECRETKEYBYTES);
    }

    /* Wipe secrets */
    OPENSSL_cleanse(expanded, sizeof(expanded));
    EVP_MD_CTX_free(ctx);
    return rc;
}

int hkem_encaps(uint8_t ct[HKEM_CIPHERTEXTBYTES],
                uint8_t ss[HKEM_SHAREDSECRETBYTES],
                const uint8_t pk[HKEM_PUBLICKEYBYTES])
{
    int rc = HKEM_ERR_ARG;
    (void)ct;
    (void)ss;
    (void)pk;

    return rc;
}

int hkem_encaps_derand(uint8_t ct[HKEM_CIPHERTEXTBYTES],
                       uint8_t ss[HKEM_SHAREDSECRETBYTES],
                       const uint8_t pk[HKEM_PUBLICKEYBYTES],
                       const uint8_t eseed[HKEM_ENCAPS_SEEDBYTES])
{
    int rc = HKEM_ERR_ARG;
    (void)ct;
    (void)ss;
    (void)pk;
    (void)eseed;

    return rc;
}

int hkem_decaps(uint8_t ss[HKEM_SHAREDSECRETBYTES],
                const uint8_t ct[HKEM_CIPHERTEXTBYTES],
                const uint8_t sk[HKEM_SECRETKEYBYTES])
{
    int rc = HKEM_ERR_ARG;
    (void)ss;
    (void)ct;
    (void)sk;

    return rc;
}
