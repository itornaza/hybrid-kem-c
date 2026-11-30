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

    /* Initialize OQS KEM */
    kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == NULL) {
        (void)fprintf(stderr, "OQS_KEM_new failed\n");
        goto cleanup;
    }

    /* Length checks */
    if ((kem->length_public_key    != 1184U) ||
        (kem->length_secret_key    != 2400U) ||
        (kem->length_ciphertext    != 1088U) ||
        (kem->length_shared_secret !=   32U)) {
        (void)fprintf(stderr, "unexpected ML-KEM-768 sizes\n");
        goto cleanup;
    }

    /* Memory allocations */
    pk_a = malloc(kem->length_public_key);
    if (pk_a == NULL) {
        (void)fprintf(stderr, "length_public_key A malloc failed\n");
        goto cleanup;
    }
    sk_a = malloc(kem->length_secret_key);
    if (sk_a == NULL) {
        (void)fprintf(stderr, "length_secret_key A malloc failed\n");
        goto cleanup;
    }
    pk_b = malloc(kem->length_public_key);
    if (pk_b == NULL) {
        (void)fprintf(stderr, "length_public_key B malloc failed\n");
        goto cleanup;
    }
    sk_b = malloc(kem->length_secret_key);
    if (sk_b == NULL) {
        (void)fprintf(stderr, "length_secret_key B malloc failed\n");
        goto cleanup;
    }
    ct = malloc(kem->length_ciphertext);
    if (ct == NULL) {
        (void)fprintf(stderr, "length_ciphertext malloc failed\n");
        goto cleanup;
    }
    ss_enc = malloc(kem->length_shared_secret);
    if (ss_enc == NULL) {
        (void)fprintf(stderr, "length_shared_secret ss_enc malloc failed\n");
        goto cleanup;
    }
    ss_dec = malloc(kem->length_shared_secret);
    if (ss_dec == NULL) {
        (void)fprintf(stderr, "length_shared_secret ss_dec malloc failed\n");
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
    /* Implicit rejection: decaps succeds even with a wrong shared secret */
    if (OQS_KEM_decaps(kem, ss_dec, ct, sk_b) != OQS_SUCCESS) {
        (void)fprintf(stderr, "decaps failed\n");
        goto cleanup;
    }
    /* ...but secrets must differ */
    if (OQS_MEM_secure_bcmp(ss_enc, ss_dec, kem->length_shared_secret) == 0) {
        (void)fprintf(stderr,
                "shared secrets matched with the wrong key\n");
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
