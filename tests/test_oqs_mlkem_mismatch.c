/*
 * test_mlkem_mismatch.c
 *
 * Compares the encapsulated and decapsulated shared secrets. Decapsulate a
 * ciphertext for key pair A with B's secret key.
 * Returns 0 if the shared secrets differ (implicit rejection), 1 otherwise.
 *
 * Verifies: FR-02
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <oqs/oqs.h>
#include "test_util.h"

int main(void)
{
    int rc = EXIT_FAILURE; /* Assume failure until every step passes */
    OQS_KEM *kem    = NULL;
    uint8_t *pk_a   = NULL;
    uint8_t *sk_a   = NULL;
    uint8_t *pk_b   = NULL;
    uint8_t *sk_b   = NULL;
    uint8_t *ct     = NULL;
    uint8_t *ss_enc = NULL;
    uint8_t *ss_dec = NULL;

    /* ML-KEM-768 with size checks */
    kem = kem_768_new();
    if (kem == NULL) {
        goto cleanup;
    }

    /* Memory allocations */
    pk_a = test_alloc(kem->length_public_key, "pk_a");
    if (pk_a == NULL) {
        goto cleanup;
    }
    sk_a = test_alloc(kem->length_secret_key, "sk_a");
    if (sk_a == NULL) {
        goto cleanup;
    }
    pk_b = test_alloc(kem->length_public_key, "pk_b");
    if (pk_b == NULL) {
        goto cleanup;
    }
    sk_b = test_alloc(kem->length_secret_key, "sk_b");
    if (sk_b == NULL) {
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

    /* KEM trip from A to B */
    if (OQS_KEM_keypair(kem, pk_a, sk_a) != OQS_SUCCESS) {
        (void)fprintf(stderr, "keypair A failed\n");
        goto cleanup;
    }
    if (OQS_KEM_keypair(kem, pk_b, sk_b) != OQS_SUCCESS) {
        (void)fprintf(stderr, "keypair B failed\n");
        goto cleanup;
    }
    if (OQS_KEM_encaps(kem, ct, ss_enc, pk_a) != OQS_SUCCESS) {
        (void)fprintf(stderr, "encaps failed\n");
        goto cleanup;
    }
    /* Implicit rejection: decaps succeeds even with the wrong secret key */
    if (OQS_KEM_decaps(kem, ss_dec, ct, sk_b) != OQS_SUCCESS) {
        (void)fprintf(stderr, "decaps failed\n");
        goto cleanup;
    }
    /* ...but secrets must differ */
    if (OQS_MEM_secure_bcmp(ss_enc, ss_dec, kem->length_shared_secret) == 0) {
        (void)fprintf(stderr, "shared secrets matched with the wrong key\n");
        goto cleanup;
    }
    rc = EXIT_SUCCESS; /* Reached only if everything passed */

cleanup:
    /* Free secrets (wiped first) */
    if (kem != NULL) {
        OQS_MEM_secure_free(sk_a, kem->length_secret_key);
        OQS_MEM_secure_free(sk_b, kem->length_secret_key);
        OQS_MEM_secure_free(ss_enc, kem->length_shared_secret);
        OQS_MEM_secure_free(ss_dec, kem->length_shared_secret);
    }
    /* Free everything else */
    free(pk_a);
    free(pk_b);
    free(ct);
    OQS_KEM_free(kem);

    return rc;
}
