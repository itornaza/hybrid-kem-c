/*
 * test_mlkem_interop.c
 *
 * Interoperability between liboqs and OpenSSL: checks that OpenSSL decapsulates
 * a liboqs encapsulated shared secret, and vice versa.
 * Returns 0 on pass, 1 on any failure (read by ctest).
 *
 * Verifies: FR-04
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include "test_util.h"

static int test_liboqs_to_openssl(void);
static int test_openssl_to_liboqs(void);

int main(void)
{
    if (test_liboqs_to_openssl() == EXIT_FAILURE) {
        return EXIT_FAILURE;
    }
    if (test_openssl_to_liboqs() == EXIT_FAILURE) {
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

static int test_liboqs_to_openssl(void)
{
    int rc = EXIT_FAILURE; /* Assume failure until every step passes */
    size_t sslen      = 0U;
    OQS_KEM *kem      = NULL;
    uint8_t *pk       = NULL;
    uint8_t *sk       = NULL;
    uint8_t *ct       = NULL;
    uint8_t *ss_enc   = NULL;
    uint8_t *ss_dec   = NULL;
    EVP_PKEY *pkey    = NULL;
    EVP_PKEY_CTX *ctx = NULL;

    /* liboqs ML-KEM-768 with size checks */
    kem = kem_768_new();
    if (kem == NULL) {
        goto cleanup;
    }
    sslen = kem->length_shared_secret;

    /* Memory allocations */
    pk = test_alloc(kem->length_public_key, "pk");
    if (pk == NULL) {
        goto cleanup;
    }
    sk = test_alloc(kem->length_secret_key, "sk");
    if (sk == NULL) {
        goto cleanup;
    }
    ct = test_alloc(kem->length_ciphertext, "ct");
    if (ct == NULL) {
        goto cleanup;
    }
    ss_enc = test_alloc(kem->length_shared_secret, "ss_enc");
    if (ss_enc == NULL) {
        goto cleanup;
    }
    ss_dec = test_alloc(kem->length_shared_secret, "ss_dec");
    if (ss_dec == NULL) {
        goto cleanup;
    }

    /* liboqs encapsulates the shared secret */
    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) {
        (void)fprintf(stderr, "keypair failed\n");
        goto cleanup;
    }
    if (OQS_KEM_encaps(kem, ct, ss_enc, pk) != OQS_SUCCESS) {
        (void)fprintf(stderr, "encaps failed\n");
        goto cleanup;
    }

    /* OpenSSL decapsulates the shared secret */
    pkey = EVP_PKEY_new_raw_private_key_ex(NULL, "ML-KEM-768", NULL,
                                           sk, kem->length_secret_key);
    if (pkey == NULL) {
        (void)fprintf(stderr, "OpenSSL ML-KEM-768 key import failed\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (ctx == NULL) {
        (void)fprintf(stderr, "ctx from pkey failed\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }
    if (EVP_PKEY_decapsulate_init(ctx, NULL) != 1) {
        (void)fprintf(stderr, "ctx decapsulate init failed\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }
    if (EVP_PKEY_decapsulate(ctx, ss_dec, &sslen, ct,
                             kem->length_ciphertext) != 1) {
        (void)fprintf(stderr, "pkey decapsulate failed\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    /* Compare liboqs and OpenSSL shared secrets */
    if (sslen != kem->length_shared_secret) {
        (void)fprintf(stderr, "shared secret lengths differ\n");
        goto cleanup;
    }
    if (OQS_MEM_secure_bcmp(ss_enc, ss_dec, kem->length_shared_secret) != 0) {
        (void)fprintf(stderr, "shared secrets differ\n");
        goto cleanup;
    }

    rc = EXIT_SUCCESS; /* Reached only if everything passed */

cleanup:
    /* Free secrets (wiped first) */
    if (kem != NULL) {
        OQS_MEM_secure_free(sk, kem->length_secret_key);
        OQS_MEM_secure_free(ss_enc, kem->length_shared_secret);
        OQS_MEM_secure_free(ss_dec, kem->length_shared_secret);
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);

    /* Free everything else */
    free(pk);
    free(ct);
    OQS_KEM_free(kem);

    return rc;
}

static int test_openssl_to_liboqs(void)
{
    int rc = EXIT_FAILURE; /* Assume failure until every step passes */
    size_t sslen      = 0U;
    size_t ctlen      = 0U;
    OQS_KEM *kem      = NULL;
    uint8_t *pk       = NULL;
    uint8_t *sk       = NULL;
    uint8_t *ct       = NULL;
    uint8_t *ss_enc   = NULL;
    uint8_t *ss_dec   = NULL;
    EVP_PKEY *pkey    = NULL;
    EVP_PKEY_CTX *ctx = NULL;

    /* liboqs ML-KEM-768 with size checks */
    kem = kem_768_new();
    if (kem == NULL) {
        goto cleanup;
    }
    sslen = kem->length_shared_secret;
    ctlen = kem->length_ciphertext;

    /* Memory allocations */
    pk = test_alloc(kem->length_public_key, "pk");
    if (pk == NULL) {
        goto cleanup;
    }
    sk = test_alloc(kem->length_secret_key, "sk");
    if (sk == NULL) {
        goto cleanup;
    }
    ct = test_alloc(kem->length_ciphertext, "ct");
    if (ct == NULL) {
        goto cleanup;
    }
    ss_enc = test_alloc(kem->length_shared_secret, "ss_enc");
    if (ss_enc == NULL) {
        goto cleanup;
    }
    ss_dec = test_alloc(kem->length_shared_secret, "ss_dec");
    if (ss_dec == NULL) {
        goto cleanup;
    }

    /* liboqs generates the key pair */
    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) {
        (void)fprintf(stderr, "keypair failed\n");
        goto cleanup;
    }

    /* OpenSSL encapsulates the shared secret */
    pkey = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL,
                                          pk, kem->length_public_key);
    if (pkey == NULL) {
        (void)fprintf(stderr, "OpenSSL ML-KEM-768 key import failed\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (ctx == NULL) {
        (void)fprintf(stderr, "ctx from pkey failed\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }
    if (EVP_PKEY_encapsulate_init(ctx, NULL) != 1) {
        (void)fprintf(stderr, "ctx encapsulate init failed\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }
    if (EVP_PKEY_encapsulate(ctx, ct, &ctlen, ss_enc, &sslen) != 1) {
        (void)fprintf(stderr, "pkey encapsulate failed\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    /* liboqs decapsulates the shared secret */
    if (OQS_KEM_decaps(kem, ss_dec, ct, sk) != OQS_SUCCESS) {
        (void)fprintf(stderr, "decaps failed\n");
        goto cleanup;
    }

    /* Compare liboqs and OpenSSL shared secrets */
    if (sslen != kem->length_shared_secret) {
        (void)fprintf(stderr, "shared secret lengths differ\n");
        goto cleanup;
    }
    if (ctlen != kem->length_ciphertext) {
        (void)fprintf(stderr, "ciphertext lengths differ\n");
        goto cleanup;
    }
    if (OQS_MEM_secure_bcmp(ss_enc, ss_dec, kem->length_shared_secret) != 0) {
        (void)fprintf(stderr, "shared secrets differ\n");
        goto cleanup;
    }

    rc = EXIT_SUCCESS; /* Reached only if everything passed */

cleanup:
    /* Free secrets (wiped first) */
    if (kem != NULL) {
        OQS_MEM_secure_free(sk, kem->length_secret_key);
        OQS_MEM_secure_free(ss_enc, kem->length_shared_secret);
        OQS_MEM_secure_free(ss_dec, kem->length_shared_secret);
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);

    /* Free everything else */
    free(pk);
    free(ct);
    OQS_KEM_free(kem);

    return rc;
}
