/** \brief mlkem-native's fips202.h interface on top of PSA driver dispatch.
 */
/*  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef TF_PSA_CRYPTO_SRC_FIPS202_MLKEM_PSA_H
#define TF_PSA_CRYPTO_SRC_FIPS202_MLKEM_PSA_H

#include <tf-psa-crypto/build_info.h>
#include <psa_crypto_driver_wrappers.h>

#include <stdint.h>
#include <string.h>

#if !defined(TF_PSA_CRYPTO_PQCP_OWN_SHAKE)

/* Make sure that SHA3/SHAKE operation setup won't fail at runtime because
 * the algorithm is disabled. */
#if !defined(PSA_WANT_ALG_SHAKE128)
#error "PSA SHAKE128 required for MLKEM, but not enabled"
#endif
#if !defined(PSA_WANT_ALG_SHAKE256)
#error "PSA SHAKE256 required for MLKEM, but not enabled"
#endif
#if !defined(PSA_WANT_ALG_SHA3_256)
#error "PSA SHA3-256 required for MLKEM, but not enabled"
#endif
#if !defined(PSA_WANT_ALG_SHA3_512)
#error "PSA SHA3-512 required for MLKEM, but not enabled"
#endif

/* All the FIPS 202 callbacks return void, so there's no channel for
 * reporting a runtime failure. This is the same limitation as for
 * mldsa-native: see fips202_psa.h and
 * https://github.com/Mbed-TLS/TF-PSA-Crypto/issues/744
 */

/* mlkem-native expects this header to define these constants. */
#define SHAKE128_RATE 168
#define SHAKE256_RATE 136
#define SHA3_256_RATE 136
#define SHA3_384_RATE 104
#define SHA3_512_RATE 72
#define SHA3_256_HASHBYTES 32
#define SHA3_512_HASHBYTES 64

typedef psa_xof_operation_t mlk_shake128ctx;

static inline void mlk_shake128_init(mlk_shake128ctx *state)
{
    memset(state, 0, sizeof(*state));
    (void) psa_driver_wrapper_xof_setup(state, PSA_ALG_SHAKE128);
}

/* mlkem-native absorbs exactly once per context. */
static inline void mlk_shake128_absorb_once(mlk_shake128ctx *state,
                                            const uint8_t *in, size_t inlen)
{
    (void) psa_driver_wrapper_xof_update(state, in, inlen);
}

static inline void mlk_shake128_squeezeblocks(uint8_t *out, size_t nblocks,
                                              mlk_shake128ctx *state)
{
    (void) psa_driver_wrapper_xof_output(state, out, nblocks * SHAKE128_RATE);
}

static inline void mlk_shake128_release(mlk_shake128ctx *state)
{
    (void) psa_driver_wrapper_xof_abort(state);
}

/* One-shot SHAKE256 (used for the implicit rejection key J(z || c)). */
static inline void mlk_shake256(uint8_t *out, size_t outlen,
                                const uint8_t *in, size_t inlen)
{
    psa_xof_operation_t state;
    memset(&state, 0, sizeof(state));
    (void) psa_driver_wrapper_xof_setup(&state, PSA_ALG_SHAKE256);
    (void) psa_driver_wrapper_xof_update(&state, in, inlen);
    (void) psa_driver_wrapper_xof_output(&state, out, outlen);
    (void) psa_driver_wrapper_xof_abort(&state);
}

/* One-shot SHA3-256 (H in FIPS 203). */
static inline void mlk_sha3_256(uint8_t *out, const uint8_t *in, size_t inlen)
{
    size_t length;
    (void) psa_driver_wrapper_hash_compute(PSA_ALG_SHA3_256, in, inlen,
                                           out, SHA3_256_HASHBYTES, &length);
}

/* One-shot SHA3-512 (G in FIPS 203). */
static inline void mlk_sha3_512(uint8_t *out, const uint8_t *in, size_t inlen)
{
    size_t length;
    (void) psa_driver_wrapper_hash_compute(PSA_ALG_SHA3_512, in, inlen,
                                           out, SHA3_512_HASHBYTES, &length);
}

#endif /* !defined(TF_PSA_CRYPTO_PQCP_OWN_SHAKE) */

#endif /* TF_PSA_CRYPTO_SRC_FIPS202_MLKEM_PSA_H */
