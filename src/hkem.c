/*
 * hkem.c
 *
 * Implements the small X-Wing API defined in hkem.h
 * All functions return HKEM_OK (0) on success or a negative HKEM_ERR_* code.
 *
 * Implements: FR-05, FR-07, FR-08, FR-09, IF-04, SEC-02, SEC-03, SEC-08
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stddef.h>
#include <string.h>
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include "hkem.h"
#include "xwing_params.h"

static int x25519_derive(uint8_t ss_X[XWING_X25519_BYTES],
                         EVP_PKEY *pkey,
                         const uint8_t peer_pk[XWING_X25519_BYTES]);

static int xwing_combiner(uint8_t ss[HKEM_SHAREDSECRETBYTES],
                          const uint8_t ss_M[HKEM_SHAREDSECRETBYTES],
                          const uint8_t ss_X[XWING_X25519_BYTES],
                          const uint8_t ct_X[XWING_X25519_BYTES],
                          const uint8_t pk_X[XWING_X25519_BYTES]);

/* Internal buffer layouts */
_Static_assert((XWING_MLKEM_SEEDBYTES + XWING_X25519_BYTES)
               == XWING_EXPANDED_BYTES, "expanded layout");
_Static_assert((XWING_X25519_BYTES * 2U) == HKEM_ENCAPS_SEEDBYTES,
               "eseed layout");

/* Interface contract with liboqs (see ICD) */
_Static_assert(((size_t)OQS_KEM_ml_kem_768_length_public_key
               + XWING_X25519_BYTES) == HKEM_PUBLICKEYBYTES, "pk layout");
_Static_assert(((size_t)OQS_KEM_ml_kem_768_length_ciphertext
               + XWING_X25519_BYTES) == HKEM_CIPHERTEXTBYTES, "ct layout");
_Static_assert((size_t)OQS_KEM_ml_kem_768_length_keypair_seed
               == XWING_MLKEM_SEEDBYTES, "keypair seed");
_Static_assert((size_t)OQS_KEM_ml_kem_768_length_encaps_seed
               == (HKEM_ENCAPS_SEEDBYTES - XWING_X25519_BYTES), "encaps seed");

/* cppcheck-suppress misra-c2012-8.7 ; DV-05 public API declared in hkem.h */
int hkem_keygen(uint8_t pk[HKEM_PUBLICKEYBYTES],
                uint8_t sk[HKEM_SECRETKEYBYTES])
{
    int     rc = HKEM_OK;
    uint8_t seed[HKEM_KEYGEN_SEEDBYTES];

    /* Argument checks */
    if ((pk == NULL) || (sk == NULL)) {
        rc = HKEM_ERR_ARG;
    }

    /* Random seed */
    if (rc == HKEM_OK) {
        if (RAND_priv_bytes(seed, (int)sizeof(seed)) != 1) {
            rc = HKEM_ERR_RNG;
        }
    }

    /* Key generation */
    if (rc == HKEM_OK) {
        rc = hkem_keygen_derand(pk, sk, seed);
    }

    /* Wipe secrets */
    OPENSSL_cleanse(seed, sizeof(seed));

    /* Cleanup */
    if ((rc != HKEM_OK) && (rc != HKEM_ERR_ARG)) {
        (void)memset(pk, 0, HKEM_PUBLICKEYBYTES);
        OPENSSL_cleanse(sk, HKEM_SECRETKEYBYTES);
    }

    return rc;
}

int hkem_keygen_derand(uint8_t pk[HKEM_PUBLICKEYBYTES],
                       uint8_t sk[HKEM_SECRETKEYBYTES],
                       const uint8_t seed[HKEM_KEYGEN_SEEDBYTES])
{
    int            rc    = HKEM_OK;
    uint8_t        expanded[XWING_EXPANDED_BYTES];
    uint8_t        sk_M_tmp[OQS_KEM_ml_kem_768_length_secret_key];
    const uint8_t *sk_X  = &expanded[XWING_MLKEM_SEEDBYTES];
    uint8_t       *pk_X  = NULL;
    EVP_MD_CTX    *xctx  = NULL;
    EVP_PKEY      *pkey  = NULL;
    size_t         len   = XWING_X25519_BYTES;

    /* Argument checks */
    if ((pk == NULL) || (sk == NULL) || (seed == NULL)) {
        rc = HKEM_ERR_ARG;
    }

    /* Seed expansion */
    if (rc == HKEM_OK) {
        pk_X = &pk[OQS_KEM_ml_kem_768_length_public_key];
        xctx = EVP_MD_CTX_new();
        if (xctx == NULL) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestInit_ex(xctx, EVP_shake256(), NULL) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestUpdate(xctx, seed, HKEM_KEYGEN_SEEDBYTES) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestFinalXOF(xctx, expanded, sizeof(expanded)) != 1) {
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
    OPENSSL_cleanse(sk_M_tmp, sizeof(sk_M_tmp));
    EVP_MD_CTX_free(xctx);
    EVP_PKEY_free(pkey);

    /* Cleanup */
    if ((rc != HKEM_OK) && (rc != HKEM_ERR_ARG)) {
        (void)memset(pk, 0, HKEM_PUBLICKEYBYTES);
    }

    return rc;
}

/* cppcheck-suppress misra-c2012-8.7 ; DV-05 public API declared in hkem.h */
int hkem_encaps(uint8_t ct[HKEM_CIPHERTEXTBYTES],
                uint8_t ss[HKEM_SHAREDSECRETBYTES],
                const uint8_t pk[HKEM_PUBLICKEYBYTES])
{
    int     rc = HKEM_OK;
    uint8_t eseed[HKEM_ENCAPS_SEEDBYTES];

    /* Argument checks */
    if ((ct == NULL) || (ss == NULL) || (pk == NULL)) {
        rc = HKEM_ERR_ARG;
    }

    /* Random eseed */
    if (rc == HKEM_OK) {
        if (RAND_priv_bytes(eseed, (int)sizeof(eseed)) != 1) {
            rc = HKEM_ERR_RNG;
        }
    }

    /* Encapsulation */
    if (rc == HKEM_OK) {
        rc = hkem_encaps_derand(ct, ss, pk, eseed);
    }

    /* Wipe secrets */
    OPENSSL_cleanse(eseed, sizeof(eseed));

    /* Cleanup */
    if ((rc != HKEM_OK) && (rc != HKEM_ERR_ARG)) {
        (void)memset(ct, 0, HKEM_CIPHERTEXTBYTES);
        OPENSSL_cleanse(ss, HKEM_SHAREDSECRETBYTES);
    }

    return rc;
}

int hkem_encaps_derand(uint8_t ct[HKEM_CIPHERTEXTBYTES],
                       uint8_t ss[HKEM_SHAREDSECRETBYTES],
                       const uint8_t pk[HKEM_PUBLICKEYBYTES],
                       const uint8_t eseed[HKEM_ENCAPS_SEEDBYTES])
{
    int            rc    = HKEM_OK;
    uint8_t        ss_X[XWING_X25519_BYTES];
    uint8_t        ss_M[HKEM_SHAREDSECRETBYTES];
    const uint8_t *pk_X  = NULL;
    const uint8_t *ek_X  = NULL;
    uint8_t       *ct_X  = NULL;
    EVP_PKEY      *pkey  = NULL;
    size_t         len   = XWING_X25519_BYTES;

    /* Argument checks */
    if ((ct == NULL) || (ss == NULL) || (pk == NULL) || (eseed == NULL)) {
        rc = HKEM_ERR_ARG;
    }

    /* X25519 encapsulation */

    /* Generate ek_X */
    if (rc == HKEM_OK) {
        pk_X = &pk[OQS_KEM_ml_kem_768_length_public_key];
        ct_X = &ct[OQS_KEM_ml_kem_768_length_ciphertext];
        ek_X = &eseed[XWING_X25519_BYTES];
        pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL,
                                            ek_X, XWING_X25519_BYTES);
        if (pkey == NULL) {
            rc = HKEM_ERR_X25519;
        }
    }

    /* Generate ct_X */
    if (rc == HKEM_OK) {
        if ((EVP_PKEY_get_raw_public_key(pkey, ct_X, &len) != 1)
            || (len != XWING_X25519_BYTES)) {
            rc = HKEM_ERR_X25519;
        }
    }

    /* Generate ss_X */
    if (rc == HKEM_OK) {
        rc = x25519_derive(ss_X, pkey, pk_X);
    }

    /* ML-KEM-768 encapsulation */
    if (rc == HKEM_OK) {
        if (OQS_KEM_ml_kem_768_encaps_derand(ct, ss_M, pk, &eseed[0])
            != OQS_SUCCESS) {
            rc = HKEM_ERR_MLKEM;
        }
    }

    /* Generate ss */
    if (rc == HKEM_OK) {
        rc = xwing_combiner(ss, ss_M, ss_X, ct_X, pk_X);
    }

    /* Wipe secrets */
    OPENSSL_cleanse(ss_X, sizeof(ss_X));
    OPENSSL_cleanse(ss_M, sizeof(ss_M));
    EVP_PKEY_free(pkey);

    /* Cleanup */
    if ((rc != HKEM_OK) && (rc != HKEM_ERR_ARG)) {
        (void)memset(ct, 0, HKEM_CIPHERTEXTBYTES);
        OPENSSL_cleanse(ss, HKEM_SHAREDSECRETBYTES);
    }

    return rc;
}

/* cppcheck-suppress misra-c2012-8.7 ; DV-05 public API declared in hkem.h */
int hkem_decaps(uint8_t ss[HKEM_SHAREDSECRETBYTES],
                const uint8_t ct[HKEM_CIPHERTEXTBYTES],
                const uint8_t sk[HKEM_SECRETKEYBYTES])
{
    int            rc    = HKEM_OK;
    uint8_t        expanded[XWING_EXPANDED_BYTES];
    uint8_t        sk_M[OQS_KEM_ml_kem_768_length_secret_key];
    uint8_t        pk_M_tmp[OQS_KEM_ml_kem_768_length_public_key];
    uint8_t        ss_M[HKEM_SHAREDSECRETBYTES];
    uint8_t        pk_X[XWING_X25519_BYTES];
    uint8_t        ss_X[XWING_X25519_BYTES];
    const uint8_t *sk_X  = &expanded[XWING_MLKEM_SEEDBYTES];
    const uint8_t *ct_X  = NULL;
    EVP_MD_CTX    *xctx  = NULL;
    EVP_PKEY      *pkey  = NULL;
    size_t         len   = XWING_X25519_BYTES;

    /* Argument checks */
    if ((ss == NULL) || (ct == NULL) || (sk == NULL)) {
        rc = HKEM_ERR_ARG;
    }

    /* sk expansion */
    if (rc == HKEM_OK) {
        ct_X = &ct[OQS_KEM_ml_kem_768_length_ciphertext];
        xctx = EVP_MD_CTX_new();
        if (xctx == NULL) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestInit_ex(xctx, EVP_shake256(), NULL) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestUpdate(xctx, sk, HKEM_SECRETKEYBYTES) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestFinalXOF(xctx, expanded, sizeof(expanded)) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }

    /* Rebuild sk_M */
    if (rc == HKEM_OK) {
        if (OQS_KEM_ml_kem_768_keypair_derand(pk_M_tmp, sk_M, &expanded[0])
            != OQS_SUCCESS) {
            rc = HKEM_ERR_MLKEM;
        }
    }

    /* ML-KEM-768 decapsulation */
    if (rc == HKEM_OK) {
        if (OQS_KEM_ml_kem_768_decaps(ss_M, &ct[0], sk_M) != OQS_SUCCESS) {
            rc = HKEM_ERR_MLKEM;
        }
    }

    /* X25519 decapsulation */

    /* Rebuild pk_X */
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

    /* Generate ss_X */
    if (rc == HKEM_OK) {
        rc = x25519_derive(ss_X, pkey, ct_X);
    }

    /* Generate ss */
    if (rc == HKEM_OK) {
        rc = xwing_combiner(ss, ss_M, ss_X, ct_X, pk_X);
    }

    /* Wipe secrets */
    OPENSSL_cleanse(expanded, sizeof(expanded));
    OPENSSL_cleanse(sk_M, sizeof(sk_M));
    OPENSSL_cleanse(ss_M, sizeof(ss_M));
    OPENSSL_cleanse(ss_X, sizeof(ss_X));
    EVP_MD_CTX_free(xctx);
    EVP_PKEY_free(pkey);

    /* Cleanup */
    if ((rc != HKEM_OK) && (rc != HKEM_ERR_ARG)) {
        OPENSSL_cleanse(ss, HKEM_SHAREDSECRETBYTES);
    }

    return rc;
}

static int x25519_derive(uint8_t ss_X[XWING_X25519_BYTES],
                         EVP_PKEY *pkey,
                         const uint8_t peer_pk[XWING_X25519_BYTES])
{
    int           rc    = HKEM_OK;
    EVP_PKEY     *peer  = NULL;
    EVP_PKEY_CTX *dctx  = NULL;
    size_t        len   = XWING_X25519_BYTES;

    /* Argument checks */
    if ((ss_X == NULL) || (pkey == NULL) || (peer_pk == NULL)) {
        rc = HKEM_ERR_ARG;
    }

    /* Derive ss_X */
    if (rc == HKEM_OK) {
        peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pk,
                                           XWING_X25519_BYTES);
        if (peer == NULL) {
            rc = HKEM_ERR_X25519;
        }
    }
    if (rc == HKEM_OK) {
        dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        if (dctx == NULL) {
            rc = HKEM_ERR_X25519;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_PKEY_derive_init(dctx) != 1) {
            rc = HKEM_ERR_X25519;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_PKEY_derive_set_peer(dctx, peer) != 1) {
            rc = HKEM_ERR_X25519;
        }
    }
    if (rc == HKEM_OK) {
        if ((EVP_PKEY_derive(dctx, ss_X, &len) != 1)
            || (len != XWING_X25519_BYTES)) {
            rc = HKEM_ERR_X25519;
        }
    }

    /* Wipe secrets */
    EVP_PKEY_free(peer);
    EVP_PKEY_CTX_free(dctx);

    /* Cleanup */
    if ((rc != HKEM_OK) && (rc != HKEM_ERR_ARG)) {
        OPENSSL_cleanse(ss_X, XWING_X25519_BYTES);
    }

    return rc;
}

static int xwing_combiner(uint8_t ss[HKEM_SHAREDSECRETBYTES],
                          const uint8_t ss_M[HKEM_SHAREDSECRETBYTES],
                          const uint8_t ss_X[XWING_X25519_BYTES],
                          const uint8_t ct_X[XWING_X25519_BYTES],
                          const uint8_t pk_X[XWING_X25519_BYTES])
{
    int                  rc    = HKEM_OK;
    EVP_MD_CTX          *hctx  = NULL;
    unsigned int         mdlen = 0U;
    static const uint8_t xwing_label[XWING_LABEL_BYTES] = {
        0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c
    };

    /* Argument checks */
    if ((ss == NULL) || (ss_M == NULL) || (ss_X == NULL) || (ct_X == NULL)
        || (pk_X == NULL)) {
        rc = HKEM_ERR_ARG;
    }

    /* Combine elements one by one */
    if (rc == HKEM_OK) {
        hctx = EVP_MD_CTX_new();
        if (hctx == NULL) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestInit_ex(hctx, EVP_sha3_256(), NULL) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestUpdate(hctx, ss_M, HKEM_SHAREDSECRETBYTES) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestUpdate(hctx, ss_X, XWING_X25519_BYTES) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestUpdate(hctx, ct_X, XWING_X25519_BYTES) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestUpdate(hctx, pk_X, XWING_X25519_BYTES) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if (EVP_DigestUpdate(hctx, xwing_label, XWING_LABEL_BYTES) != 1) {
            rc = HKEM_ERR_HASH;
        }
    }
    if (rc == HKEM_OK) {
        if ((EVP_DigestFinal_ex(hctx, ss, &mdlen) != 1)
            || (mdlen != HKEM_SHAREDSECRETBYTES)) {
            rc = HKEM_ERR_HASH;
        }
    }

    /* Wipe secrets */
    EVP_MD_CTX_free(hctx);

    /* Cleanup */
    if ((rc != HKEM_OK) && (rc != HKEM_ERR_ARG)) {
        OPENSSL_cleanse(ss, HKEM_SHAREDSECRETBYTES);
    }

    return rc;
}
