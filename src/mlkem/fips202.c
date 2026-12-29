/*
 * fips202.c
 *
 * SHA3-256, SHA3-512, SHAKE128 and SHAKE256 sponge as defined in FIPS 202,
 * for use by ML-KEM-768 (FIPS 203, Section 4.1).
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stddef.h>
#include <stdint.h>
#include "fips202.h"

/* XOR byte b into the state at byte offset pos (little-endian lanes) */
static void hkc_xor_byte(uint64_t s[HKC_MLKEM_KECCAK_LANES],
                         uint32_t pos, uint8_t b);

/* Read byte pos of the state (little-endian lanes) */
static uint8_t hkc_get_byte(const uint64_t s[HKC_MLKEM_KECCAK_LANES],
                            uint32_t pos);

void hkc_mlkem_keccak_init(hkc_mlkem_keccak_ctx *ctx, uint32_t rate)
{
    uint32_t i;
    for (i = 0U; i < HKC_MLKEM_KECCAK_LANES; i++) {
        ctx->s[i] = 0U;
    }
    ctx->rate = rate;
    ctx->pos  = 0U;
}

void hkc_mlkem_keccak_absorb(hkc_mlkem_keccak_ctx *ctx,
                             const uint8_t *in, size_t inlen)
{
    size_t i;
    for (i = 0U; i < inlen; i++) {
        hkc_xor_byte(ctx->s, ctx->pos, in[i]);
        ctx->pos++;
        if (ctx->pos == ctx->rate) {
            hkc_mlkem_keccakf1600(ctx->s);
            ctx->pos = 0U;
        }
    }
}

void hkc_mlkem_keccak_finalize(hkc_mlkem_keccak_ctx *ctx, uint8_t ds)
{
    hkc_xor_byte(ctx->s, ctx->pos, ds);
    hkc_xor_byte(ctx->s, ctx->rate - 1U, 0x80U);
    hkc_mlkem_keccakf1600(ctx->s);
    ctx->pos = 0U;
}

void hkc_mlkem_keccak_squeeze(hkc_mlkem_keccak_ctx *ctx,
                              uint8_t *out, size_t outlen)
{
    size_t i;
    for (i = 0U; i < outlen; i++) {
        if (ctx->pos == ctx->rate) {
            hkc_mlkem_keccakf1600(ctx->s);
            ctx->pos = 0U;
        }
        out[i] = hkc_get_byte(ctx->s, ctx->pos);
        ctx->pos++;
    }
}

void hkc_mlkem_sha3_256(uint8_t out[HKC_MLKEM_SHA3_256_BYTES],
                        const uint8_t *in, size_t inlen)
{
    hkc_mlkem_keccak_ctx ctx;
    hkc_mlkem_keccak_init(&ctx, HKC_MLKEM_SHA3_256_RATE);
    hkc_mlkem_keccak_absorb(&ctx, in, inlen);
    hkc_mlkem_keccak_finalize(&ctx, HKC_MLKEM_SHA3_DS);
    hkc_mlkem_keccak_squeeze(&ctx, out, HKC_MLKEM_SHA3_256_BYTES);
}

void hkc_mlkem_sha3_512(uint8_t out[HKC_MLKEM_SHA3_512_BYTES],
                        const uint8_t *in, size_t inlen)
{
    hkc_mlkem_keccak_ctx ctx;
    hkc_mlkem_keccak_init(&ctx, HKC_MLKEM_SHA3_512_RATE);
    hkc_mlkem_keccak_absorb(&ctx, in, inlen);
    hkc_mlkem_keccak_finalize(&ctx, HKC_MLKEM_SHA3_DS);
    hkc_mlkem_keccak_squeeze(&ctx, out, HKC_MLKEM_SHA3_512_BYTES);
}

void hkc_mlkem_shake256(uint8_t *out, size_t outlen,
                        const uint8_t *in, size_t inlen)
{
    hkc_mlkem_keccak_ctx ctx;
    hkc_mlkem_keccak_init(&ctx, HKC_MLKEM_SHAKE256_RATE);
    hkc_mlkem_keccak_absorb(&ctx, in, inlen);
    hkc_mlkem_keccak_finalize(&ctx, HKC_MLKEM_SHAKE_DS);
    hkc_mlkem_keccak_squeeze(&ctx, out, outlen);
}

static void hkc_xor_byte(uint64_t s[HKC_MLKEM_KECCAK_LANES],
                         uint32_t pos, uint8_t b)
{
    s[pos / 8U] ^= (uint64_t)b << (8U * (pos % 8U));
}

static uint8_t hkc_get_byte(const uint64_t s[HKC_MLKEM_KECCAK_LANES],
                            uint32_t pos)
{
    return (uint8_t)(s[pos / 8U] >> (8U * (pos % 8U)));
}
