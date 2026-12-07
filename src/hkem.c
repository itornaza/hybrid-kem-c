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

#define XWING_EXPANDED_BYTES  96U
#define XWING_MLKEM_SEEDBYTES 64U
#define XWING_X25519_BYTES    32U

_Static_assert((XWING_MLKEM_SEEDBYTES + XWING_X25519_BYTES)
               == XWING_EXPANDED_BYTES, "expanded layout");
_Static_assert(((size_t)OQS_KEM_ml_kem_768_length_public_key
               + XWING_X25519_BYTES) == HKEM_PUBLICKEYBYTES, "pk layout");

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
    uint8_t        expanded[XWING_EXPANDED_BYTES];
    uint8_t        sk_M_tmp[OQS_KEM_ml_kem_768_length_secret_key];
    int            rc       = HKEM_OK;
    EVP_MD_CTX    *ctx      = EVP_MD_CTX_new();
    EVP_PKEY      *pkey     = NULL;
    size_t         len      = XWING_X25519_BYTES;
    const uint8_t *sk_X     = &expanded[XWING_MLKEM_SEEDBYTES];
    uint8_t       *pk_X     = &pk[OQS_KEM_ml_kem_768_length_public_key];

    /* Seed expansion */
    if (ctx == NULL) {
        rc = HKEM_ERR_HASH;
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestUpdate(ctx, seed, HKEM_KEYGEN_SEEDBYTES) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestFinalXOF(ctx, expanded, sizeof(expanded)) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }

    /* ML-KEM-768 keypair */
    if (rc == HKEM_OK) {
        if (OQS_KEM_ml_kem_768_keypair_derand(pk, sk_M_tmp, expanded)
            != OQS_SUCCESS) {
            rc = HKEM_ERR_MLKEM;
        }
    }

    /* X25519 keypair */
    if (rc == HKEM_OK) {
        pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL,
                                            sk_X, XWING_X25519_BYTES);
        if (pkey == NULL) {
            rc = HKEM_ERR_X25519;
        }
    }
    if (rc == HKEM_OK) {
        if ((EVP_PKEY_get_raw_public_key(pkey, pk_X, &len) != 1)
            || (len != XWING_X25519_BYTES)) {
            rc = HKEM_ERR_X25519;
        }
    }

    /* Initialise the secret key */
    if (rc == HKEM_OK) {
        (void)memmove(sk, seed, HKEM_SECRETKEYBYTES);
    }

    /* Wipe secrets */
    OPENSSL_cleanse(expanded, sizeof(expanded));
    EVP_MD_CTX_free(ctx);
    OPENSSL_cleanse(sk_M_tmp, sizeof(sk_M_tmp));
    EVP_PKEY_free(pkey);

    /* Cleanup */
    if (rc != HKEM_OK) {
        (void)memset(pk, 0, HKEM_PUBLICKEYBYTES);
    }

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
