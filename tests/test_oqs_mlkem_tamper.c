/*
 * test_mlkem_tamper.c
 *
 * A tampered ciphertext decapsulates to a shared secret without an error.
 * Returns 0 if shared secrets differ (implicit rejection), 1 otherwise.
 *
 * Verifies: FR-03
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
    uint8_t *pk     = NULL;
    uint8_t *sk     = NULL;
    uint8_t *ct     = NULL;
    uint8_t *ss_enc = NULL;
    uint8_t *ss_dec = NULL;

    /* ML-KEM-768 with size checks */
    kem = kem_768_new();
    if (kem == NULL) {
        goto cleanup;
    }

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

    /* Key generation and encapsulation */
    if (OQS_KEM_keypair(kem, pk, sk) != OQS_SUCCESS) {
        (void)fprintf(stderr, "keypair failed\n");
        goto cleanup;
    }
    if (OQS_KEM_encaps(kem, ct, ss_enc, pk) != OQS_SUCCESS) {
        (void)fprintf(stderr, "encaps failed\n");
        goto cleanup;
    }

    /* Tamper: flip the least significant bit of the first ciphertext byte */
    ct[0] ^= 0x01;

    /* Implicit rejection: decaps succeeds even on a tampered ciphertext */
    if (OQS_KEM_decaps(kem, ss_dec, ct, sk) != OQS_SUCCESS) {
        (void)fprintf(stderr, "decaps failed\n");
        goto cleanup;
    }
    /* ...but the shared secrets must differ */
    if (OQS_MEM_secure_bcmp(ss_enc, ss_dec, kem->length_shared_secret) == 0) {
        (void)fprintf(stderr,
                "shared secrets matched with tampered ciphertext\n");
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
    /* Free everything else */
    free(pk);
    free(ct);
    OQS_KEM_free(kem);

    return rc;
}
