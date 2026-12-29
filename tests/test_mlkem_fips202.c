/*
 * test_mlkem_fips202.c
 *
 * Tests for the Keccak-f[1600] permutation and the FIPS 202 sponge
 * (SHA3-256, SHA3-512, SHAKE128, SHAKE256).
 *
 * Implements: EDU-01
 *
 * Copyright (c) 2026 ion-
 * SPDX-License-Identifier: MIT
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include "fips202.h"
#include "keccak.h"

#define TEST_LONG_LEN     200U    /* > every rate: forces mid-absorb permute */
#define TEST_SQUEEZE_LEN  504U    /* 3 SHAKE128 blocks */
#define TEST_SQUEEZE_STEP 3U      /* SampleNTT squeezes 3 bytes at a time */
#define TEST_MAX_OUT      64U
#define TEST_KECCAK_ITERS 262144U /* Core keccak_tests */
#define TEST_LANE_BYTES   8U
#define TEST_SHA256_BYTES 32U

typedef enum { T_SHA3_256, T_SHA3_512, T_SHAKE128, T_SHAKE256 } test_fn;

typedef struct {
    const char    *name;
    test_fn        fn;
    const uint8_t *msg;
    size_t         msglen;
    size_t         outlen;
    const char    *hex;
} test_vector;

static uint8_t       long_msg[TEST_LONG_LEN];   /* filled with 0xa3 */
static const uint8_t abc[] = { 0x61U, 0x62U, 0x63U };

/*
 * Known answers. Empty and 1600-bit (200 x 0xa3) messages: NIST FIPS 202
 * example values (SHA3-256/512_Msg0/_1600, SHAKE128/256_Msg0/_Msg1600),
 * https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/
 * example-values; SHAKE outputs are the leading bytes of NIST's 4096-bit
 * outputs. "abc": computed with Python 3 hashlib, cross-check only.
 */
static const test_vector vectors[] = {
    { "sha3_256 empty", T_SHA3_256, NULL, 0U, 32U,
      "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a" },
    { "sha3_256 abc", T_SHA3_256, abc, 3U, 32U,
      "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532" },
    { "sha3_256 a3x200", T_SHA3_256, long_msg, TEST_LONG_LEN, 32U,
      "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787" },
    { "sha3_512 empty", T_SHA3_512, NULL, 0U, 64U,
      "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
      "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26" },
    { "sha3_512 abc", T_SHA3_512, abc, 3U, 64U,
      "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
      "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0" },
    { "sha3_512 a3x200", T_SHA3_512, long_msg, TEST_LONG_LEN, 64U,
      "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca8"
      "1b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00" },
    { "shake128 empty", T_SHAKE128, NULL, 0U, 32U,
      "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26" },
    { "shake128 abc", T_SHAKE128, abc, 3U, 32U,
      "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8" },
    { "shake128 a3x200", T_SHAKE128, long_msg, TEST_LONG_LEN, 32U,
      "131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037" },
    { "shake256 empty", T_SHAKE256, NULL, 0U, 64U,
      "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
      "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be" },
    { "shake256 abc", T_SHAKE256, abc, 3U, 64U,
      "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
      "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4" },
    { "shake256 a3x200", T_SHAKE256, long_msg, TEST_LONG_LEN, 64U,
      "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d"
      "2d700caae7396ece96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b" }
};

/*
 * Bitcoin Core keccak_tests (src/test/crypto_tests.cpp at bdb8ead):
 * SHA-256 over the 262144 serialized states. Core prints it as a uint256,
 * which reverses the byte order, so the raw digest is this string reversed.
 */
static const char keccak_core_hex[] =
    "5f4a7f2eca7d57740ef9f1a077b4fc67328092ec62620447fe27ad8ed5f7e34f";

/* Known answers for all four functions */
static int test_vectors(void);

/* SHAKE128 absorbed in two pieces and squeezed 3 bytes at a time */
static int test_incremental(void);

/* Core's permutation test, SHA-256 from OpenSSL */
static int test_keccak_core(void);

/* Run one of the four functions */
static void run_fn(test_fn fn, const uint8_t *in, size_t inlen,
                   uint8_t *out, size_t outlen);

/* Reference SHAKE128 from OpenSSL; returns 0 on success */
static int openssl_shake128(uint8_t *out, size_t outlen,
                            const uint8_t *in, size_t inlen);

/* Compare len bytes with a lowercase hex string */
static int check_hex(const char *name, const uint8_t *got,
                     const char *hex, size_t len);

/* Value of a lowercase hex digit */
static uint8_t hex_nibble(char c);

int main(void)
{
    int rc;
    (void)memset(long_msg, 0xa3, sizeof(long_msg));
    rc = test_vectors();
    if (rc == 0) {
        rc = test_incremental();
    }
    if (rc == 0) {
        rc = test_keccak_core();
    }

    return rc;
}

static int test_vectors(void)
{
    uint8_t out[TEST_MAX_OUT];
    size_t  i;
    int     rc = 0;
    for (i = 0U; (i < (sizeof(vectors) / sizeof(vectors[0]))) && (rc == 0);
         i++) {
        const test_vector *v = &vectors[i];
        if (strlen(v->hex) != (2U * v->outlen)) {
            (void)fprintf(stderr, "%s: bad hex length\n", v->name);
            rc = 1;
        } else {
            run_fn(v->fn, v->msg, v->msglen, out, v->outlen);
            rc = check_hex(v->name, out, v->hex, v->outlen);
        }
    }

    return rc;
}

static int test_incremental(void)
{
    static const size_t splits[] = { 0U, 1U, 135U, 136U, 167U, 168U, 200U };
    uint8_t              ref[TEST_SQUEEZE_LEN];
    uint8_t              out[TEST_SQUEEZE_LEN];
    hkc_mlkem_keccak_ctx ctx;
    size_t               i;
    size_t               j;
    int                  rc;
    rc = openssl_shake128(ref, TEST_SQUEEZE_LEN, long_msg, TEST_LONG_LEN);
    if (rc != 0) {
        (void)fprintf(stderr, "incremental: OpenSSL SHAKE128 failed\n");
    }
    for (i = 0U; (i < (sizeof(splits) / sizeof(splits[0]))) && (rc == 0);
         i++) {
        hkc_mlkem_keccak_init(&ctx, HKC_MLKEM_SHAKE128_RATE);
        hkc_mlkem_keccak_absorb(&ctx, long_msg, splits[i]);
        hkc_mlkem_keccak_absorb(&ctx, &long_msg[splits[i]],
                                TEST_LONG_LEN - splits[i]);
        hkc_mlkem_keccak_finalize(&ctx, HKC_MLKEM_SHAKE_DS);
        for (j = 0U; j < TEST_SQUEEZE_LEN; j += TEST_SQUEEZE_STEP) {
            hkc_mlkem_keccak_squeeze(&ctx, &out[j], TEST_SQUEEZE_STEP);
        }
        if (memcmp(ref, out, TEST_SQUEEZE_LEN) != 0) {
            (void)fprintf(stderr, "incremental: split %zu mismatch\n",
                          splits[i]);
            rc = 1;
        }
    }

    return rc;
}

static int test_keccak_core(void)
{
    uint64_t    st[HKC_MLKEM_KECCAK_LANES] = { 0U };
    uint8_t     buf[TEST_LANE_BYTES];
    uint8_t     digest[TEST_SHA256_BYTES];
    uint8_t     rev[TEST_SHA256_BYTES];
    uint32_t    i;
    uint32_t    j;
    uint32_t    k;
    unsigned    dlen = 0U;
    int         rc   = 0;
    EVP_MD_CTX *md   = EVP_MD_CTX_new();
    if ((md == NULL) || (EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1)) {
        rc = 1;
    }
    for (i = 0U; (i < TEST_KECCAK_ITERS) && (rc == 0); i++) {
        hkc_mlkem_keccakf1600(st);
        for (j = 0U; (j < HKC_MLKEM_KECCAK_LANES) && (rc == 0); j++) {
            for (k = 0U; k < TEST_LANE_BYTES; k++) {
                buf[k] = (uint8_t)(st[j] >> (8U * k));
            }
            if (EVP_DigestUpdate(md, buf, TEST_LANE_BYTES) != 1) {
                rc = 1;
            }
        }
    }
    if ((rc == 0) && (EVP_DigestFinal_ex(md, digest, &dlen) != 1)) {
        rc = 1;
    }
    EVP_MD_CTX_free(md);
    if (rc != 0) {
        (void)fprintf(stderr, "keccak core: OpenSSL SHA-256 failed\n");
    } else {
        for (k = 0U; k < TEST_SHA256_BYTES; k++) {
            rev[k] = digest[TEST_SHA256_BYTES - 1U - k];
        }
        rc = check_hex("keccak core", rev, keccak_core_hex,
                       TEST_SHA256_BYTES);
    }

    return rc;
}

static void run_fn(test_fn fn, const uint8_t *in, size_t inlen,
                   uint8_t *out, size_t outlen)
{
    hkc_mlkem_keccak_ctx ctx;
    switch (fn) {
    case T_SHA3_256:
        hkc_mlkem_sha3_256(out, in, inlen);
        break;
    case T_SHA3_512:
        hkc_mlkem_sha3_512(out, in, inlen);
        break;
    case T_SHAKE256:
        hkc_mlkem_shake256(out, outlen, in, inlen);
        break;
    default:
        hkc_mlkem_keccak_init(&ctx, HKC_MLKEM_SHAKE128_RATE);
        hkc_mlkem_keccak_absorb(&ctx, in, inlen);
        hkc_mlkem_keccak_finalize(&ctx, HKC_MLKEM_SHAKE_DS);
        hkc_mlkem_keccak_squeeze(&ctx, out, outlen);
        break;
    }
}

static int openssl_shake128(uint8_t *out, size_t outlen,
                            const uint8_t *in, size_t inlen)
{
    int         rc = 1;
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if ((md != NULL) && (EVP_DigestInit_ex(md, EVP_shake128(), NULL) == 1)
        && (EVP_DigestUpdate(md, in, inlen) == 1)
        && (EVP_DigestFinalXOF(md, out, outlen) == 1)) {
        rc = 0;
    }
    EVP_MD_CTX_free(md);

    return rc;
}

static int check_hex(const char *name, const uint8_t *got,
                     const char *hex, size_t len)
{
    uint8_t want;
    size_t  i;
    int     rc = 0;
    for (i = 0U; (i < len) && (rc == 0); i++) {
        want = (uint8_t)((uint32_t)hex_nibble(hex[2U * i]) << 4U);
        want |= hex_nibble(hex[(2U * i) + 1U]);
        if (got[i] != want) {
            (void)fprintf(stderr, "%s: byte %zu got %02x want %02x\n",
                          name, i, (unsigned)got[i], (unsigned)want);
            rc = 1;
        }
    }

    return rc;
}

static uint8_t hex_nibble(char c)
{
    uint8_t v;
    if ((c >= '0') && (c <= '9')) {
        v = (uint8_t)(c - '0');
    } else {
        v = (uint8_t)((c - 'a') + 10);
    }

    return v;
}
