/*
 * fips202.h
 *
 * SHA3-256, SHA3-512, SHAKE128 and SHAKE256 sponge as defined in FIPS 202,
 * for use by ML-KEM-768 (FIPS 203, Section 4.1).
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#ifndef HKC_MLKEM_FIPS202_H
#define HKC_MLKEM_FIPS202_H

#include <stddef.h>
#include <stdint.h>
#include "keccak.h"

/* Rates in bytes: (1600 - 2 * security bits) / 8 */
#define HKC_MLKEM_SHA3_256_RATE   136U
#define HKC_MLKEM_SHA3_512_RATE   72U
#define HKC_MLKEM_SHAKE128_RATE   168U
#define HKC_MLKEM_SHAKE256_RATE   136U

/* Output sizes in bytes */
#define HKC_MLKEM_SHA3_256_BYTES   32U
#define HKC_MLKEM_SHA3_512_BYTES   64U

/* Domain separation bytes, padding included */
#define HKC_MLKEM_SHA3_DS        0x06U
#define HKC_MLKEM_SHAKE_DS       0x1FU

/*
 * Sponge state. After absorbing secret input the state is secret too;
 * callers must wipe it when done (the one-shot wrappers will do this
 * themselves once the hkc wipe is wired in at K-PKE).
 */
typedef struct {
    uint64_t s[HKC_MLKEM_KECCAK_LANES];
    uint32_t rate;  /* bytes */
    uint32_t pos;   /* byte offset within the rate */
} hkc_mlkem_keccak_ctx;

/*
 * Incremental sponge. Call order per context:
 * init, absorb (zero or more times), finalize, squeeze (zero or more).
 * Never absorb after finalize; call init again to reuse a context.
 */
void hkc_mlkem_keccak_init(hkc_mlkem_keccak_ctx *ctx, uint32_t rate);
void hkc_mlkem_keccak_absorb(hkc_mlkem_keccak_ctx *ctx,
                             const uint8_t *in, size_t inlen);
void hkc_mlkem_keccak_finalize(hkc_mlkem_keccak_ctx *ctx, uint8_t ds);
void hkc_mlkem_keccak_squeeze(hkc_mlkem_keccak_ctx *ctx,
                              uint8_t *out, size_t outlen);

/* One-shot wrappers */
void hkc_mlkem_sha3_256(uint8_t out[HKC_MLKEM_SHA3_256_BYTES],
                        const uint8_t *in, size_t inlen);
void hkc_mlkem_sha3_512(uint8_t out[HKC_MLKEM_SHA3_512_BYTES],
                        const uint8_t *in, size_t inlen);
void hkc_mlkem_shake256(uint8_t *out, size_t outlen,
                        const uint8_t *in, size_t inlen);

#endif /* HKC_MLKEM_FIPS202_H */
