/* PSA driver for ML-KEM using mlkem-native */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include "tf_psa_crypto_common.h"

#if defined(MBEDTLS_PSA_CRYPTO_C) && defined(TF_PSA_CRYPTO_PQCP_MLKEM_ENABLED)

#include <psa/crypto.h>
#include "psa_crypto_mlkem.h"
#include "wrap_mlkem_native.h"
#include <mbedtls/platform_util.h>

#include <string.h>

/* The size of an ML-KEM seed pair (d || z) in bytes.
 * The PSA API uses the seed pair as the key pair representation. */
#define SEED_SIZE TF_PSA_CRYPTO_PQCP_MLKEM_SEED_SIZE

/* The size of the randomness `m` used by encapsulation. */
#define ENCAPS_RANDOM_SIZE 32

/* We want to expose size values in public headers, but we don't want to
 * expose the header that defines macros for these values in mlkem-native.
 * So we define our own macros in public headers, and check that the
 * values match.
 */
MBEDTLS_STATIC_ASSERT(2 * MLKEM_SYMBYTES == TF_PSA_CRYPTO_PQCP_MLKEM_SEED_SIZE,
                      "PSA and mlkem-native disagree on the ML-KEM seed size");
MBEDTLS_STATIC_ASSERT(MLKEM_BYTES == PSA_MLKEM_SHARED_SECRET_SIZE,
                      "PSA and mlkem-native disagree on the ML-KEM shared secret size");
MBEDTLS_STATIC_ASSERT(MLKEM_SYMBYTES == ENCAPS_RANDOM_SIZE,
                      "PSA and mlkem-native disagree on the ML-KEM encaps randomness size");
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_512_ENABLED)
MBEDTLS_STATIC_ASSERT(MLKEM512_PUBLICKEYBYTES ==
                      TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_SIZE(512),
                      "PSA and mlkem-native disagree on the ML-KEM-512 public key size");
MBEDTLS_STATIC_ASSERT(MLKEM512_SECRETKEYBYTES ==
                      TF_PSA_CRYPTO_PQCP_MLKEM_EXPANDED_PRIVATE_KEY_SIZE(512),
                      "PSA and mlkem-native disagree on the ML-KEM-512 secret key size");
MBEDTLS_STATIC_ASSERT(MLKEM512_CIPHERTEXTBYTES == PSA_MLKEM_CIPHERTEXT_SIZE(512),
                      "PSA and mlkem-native disagree on the ML-KEM-512 ciphertext size");
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_768_ENABLED)
MBEDTLS_STATIC_ASSERT(MLKEM768_PUBLICKEYBYTES ==
                      TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_SIZE(768),
                      "PSA and mlkem-native disagree on the ML-KEM-768 public key size");
MBEDTLS_STATIC_ASSERT(MLKEM768_SECRETKEYBYTES ==
                      TF_PSA_CRYPTO_PQCP_MLKEM_EXPANDED_PRIVATE_KEY_SIZE(768),
                      "PSA and mlkem-native disagree on the ML-KEM-768 secret key size");
MBEDTLS_STATIC_ASSERT(MLKEM768_CIPHERTEXTBYTES == PSA_MLKEM_CIPHERTEXT_SIZE(768),
                      "PSA and mlkem-native disagree on the ML-KEM-768 ciphertext size");
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_1024_ENABLED)
MBEDTLS_STATIC_ASSERT(MLKEM1024_PUBLICKEYBYTES ==
                      TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_SIZE(1024),
                      "PSA and mlkem-native disagree on the ML-KEM-1024 public key size");
MBEDTLS_STATIC_ASSERT(MLKEM1024_SECRETKEYBYTES ==
                      TF_PSA_CRYPTO_PQCP_MLKEM_EXPANDED_PRIVATE_KEY_SIZE(1024),
                      "PSA and mlkem-native disagree on the ML-KEM-1024 secret key size");
MBEDTLS_STATIC_ASSERT(MLKEM1024_CIPHERTEXTBYTES == PSA_MLKEM_CIPHERTEXT_SIZE(1024),
                      "PSA and mlkem-native disagree on the ML-KEM-1024 ciphertext size");
#endif

static psa_status_t pqcp_to_psa_error(int ret, psa_status_t default_error)
{
    if (ret == 0) {
        return PSA_SUCCESS;
    } else if (ret == MLK_ERR_OUT_OF_MEMORY) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    } else if (ret == MLK_ERR_INVALID_PK || ret == MLK_ERR_INVALID_SK) {
        return PSA_ERROR_INVALID_ARGUMENT;
    } else {
        /* MLK_ERR_RNG_FAIL and MLK_ERR_PCT_FAIL are not expected: we
         * don't use the randomized API and we don't enable
         * MLK_CONFIG_KEYGEN_PCT. MLK_ERR_FAIL is a generic failure. */
        return default_error;
    }
}

int tf_psa_crypto_mlkem_is_parameter_set_supported(size_t bits)
{
    switch (bits) {
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_512_ENABLED)
        case 512:
            return 1;
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_768_ENABLED)
        case 768:
            return 1;
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_1024_ENABLED)
        case 1024:
            return 1;
#endif
        default:
            return 0;
    }
}

/* Thin dispatchers to the per-parameter-set functions of mlkem-native.
 * The caller must have checked that the parameter set is supported
 * and that the buffers have the right sizes for this parameter set. */

static int mlk_keypair_derand(size_t bits, uint8_t *pk, uint8_t *sk,
                              const uint8_t *coins)
{
    switch (bits) {
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_512_ENABLED)
        case 512:
            return tf_psa_crypto_pqcp_mlkem512_keypair_derand(pk, sk, coins);
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_768_ENABLED)
        case 768:
            return tf_psa_crypto_pqcp_mlkem768_keypair_derand(pk, sk, coins);
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_1024_ENABLED)
        case 1024:
            return tf_psa_crypto_pqcp_mlkem1024_keypair_derand(pk, sk, coins);
#endif
        default:
            (void) pk;
            (void) sk;
            (void) coins;
            return MLK_ERR_FAIL;
    }
}

static int mlk_enc_derand(size_t bits, uint8_t *ct, uint8_t *ss,
                          const uint8_t *pk, const uint8_t *coins)
{
    switch (bits) {
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_512_ENABLED)
        case 512:
            return tf_psa_crypto_pqcp_mlkem512_enc_derand(ct, ss, pk, coins);
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_768_ENABLED)
        case 768:
            return tf_psa_crypto_pqcp_mlkem768_enc_derand(ct, ss, pk, coins);
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_1024_ENABLED)
        case 1024:
            return tf_psa_crypto_pqcp_mlkem1024_enc_derand(ct, ss, pk, coins);
#endif
        default:
            (void) ct;
            (void) ss;
            (void) pk;
            (void) coins;
            return MLK_ERR_FAIL;
    }
}

static int mlk_dec(size_t bits, uint8_t *ss, const uint8_t *ct,
                   const uint8_t *sk)
{
    switch (bits) {
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_512_ENABLED)
        case 512:
            return tf_psa_crypto_pqcp_mlkem512_dec(ss, ct, sk);
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_768_ENABLED)
        case 768:
            return tf_psa_crypto_pqcp_mlkem768_dec(ss, ct, sk);
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_1024_ENABLED)
        case 1024:
            return tf_psa_crypto_pqcp_mlkem1024_dec(ss, ct, sk);
#endif
        default:
            (void) ss;
            (void) ct;
            (void) sk;
            return MLK_ERR_FAIL;
    }
}

static int mlk_check_pk(size_t bits, const uint8_t *pk)
{
    switch (bits) {
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_512_ENABLED)
        case 512:
            return tf_psa_crypto_pqcp_mlkem512_check_pk(pk);
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_768_ENABLED)
        case 768:
            return tf_psa_crypto_pqcp_mlkem768_check_pk(pk);
#endif
#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_1024_ENABLED)
        case 1024:
            return tf_psa_crypto_pqcp_mlkem1024_check_pk(pk);
#endif
        default:
            (void) pk;
            return MLK_ERR_FAIL;
    }
}

/* Return the parameter set corresponding to a public key length,
 * or 0 if there is none. */
static size_t bits_from_public_key_length(size_t length)
{
    if (length == TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_SIZE(512)) {
        return 512;
    } else if (length == TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_SIZE(768)) {
        return 768;
    } else if (length == TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_SIZE(1024)) {
        return 1024;
    } else {
        return 0;
    }
}

psa_status_t tf_psa_crypto_mlkem_expand_seed(
    size_t bits,
    const uint8_t *seed, size_t seed_length,
    uint8_t *ek, size_t ek_size, size_t *ek_length,
    uint8_t *dk, size_t dk_size, size_t *dk_length)
{
    *ek_length = 0;
    *dk_length = 0;

    if (!tf_psa_crypto_mlkem_is_parameter_set_supported(bits)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (seed_length != SEED_SIZE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    const size_t pk_len = TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_SIZE(bits);
    const size_t sk_len = TF_PSA_CRYPTO_PQCP_MLKEM_EXPANDED_PRIVATE_KEY_SIZE(bits);
    if (ek_size < pk_len || dk_size < sk_len) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    /* mlkem-native requires that the buffers don't overlap. Work on local
     * copies so that callers may alias the seed with an output. */
    uint8_t seed_copy[SEED_SIZE];
    memcpy(seed_copy, seed, SEED_SIZE);
    int ret = mlk_keypair_derand(bits, ek, dk, seed_copy);
    mbedtls_platform_zeroize(seed_copy, sizeof(seed_copy));
    psa_status_t status = pqcp_to_psa_error(ret, PSA_ERROR_HARDWARE_FAILURE);
    if (status == PSA_SUCCESS) {
        *ek_length = pk_len;
        *dk_length = sk_len;
    }
    return status;
}

psa_status_t tf_psa_crypto_mlkem_encapsulate_derand(
    size_t bits,
    const uint8_t *ek, size_t ek_length,
    const uint8_t m[32],
    uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length,
    uint8_t shared_secret[PSA_MLKEM_SHARED_SECRET_SIZE])
{
    *ciphertext_length = 0;

    if (!tf_psa_crypto_mlkem_is_parameter_set_supported(bits)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    /* FIPS 203 §7.2 type check */
    if (ek_length != TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_SIZE(bits)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    const size_t ct_len = PSA_MLKEM_CIPHERTEXT_SIZE(bits);
    if (ciphertext_size < ct_len) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    /* The modulus check (FIPS 203 §7.2) is done by enc_derand. */
    int ret = mlk_enc_derand(bits, ciphertext, shared_secret, ek, m);
    psa_status_t status = pqcp_to_psa_error(ret, PSA_ERROR_HARDWARE_FAILURE);
    if (status == PSA_SUCCESS) {
        *ciphertext_length = ct_len;
    }
    return status;
}

psa_status_t tf_psa_crypto_mlkem_decapsulate_expanded(
    size_t bits,
    const uint8_t *dk, size_t dk_length,
    const uint8_t *ciphertext, size_t ciphertext_length,
    uint8_t shared_secret[PSA_MLKEM_SHARED_SECRET_SIZE])
{
    if (!tf_psa_crypto_mlkem_is_parameter_set_supported(bits)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    /* FIPS 203 §7.3 type checks */
    if (dk_length != TF_PSA_CRYPTO_PQCP_MLKEM_EXPANDED_PRIVATE_KEY_SIZE(bits)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (ciphertext_length != PSA_MLKEM_CIPHERTEXT_SIZE(bits)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* The hash check (FIPS 203 §7.3) is done by dec. */
    int ret = mlk_dec(bits, shared_secret, ciphertext, dk);
    return pqcp_to_psa_error(ret, PSA_ERROR_HARDWARE_FAILURE);
}

psa_status_t tf_psa_crypto_mlkem_import_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *data, size_t data_length,
    uint8_t *key_buffer, size_t key_buffer_size,
    size_t *key_buffer_length, size_t *bits)
{
    psa_key_type_t type = psa_get_key_type(attributes);
    size_t attr_bits = psa_get_key_bits(attributes);

    *key_buffer_length = 0;

    if (type == PSA_KEY_TYPE_ML_KEM_KEY_PAIR) {
        /* The parameter set can't be deduced from a seed pair. */
        if (attr_bits == 0) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        if (!tf_psa_crypto_mlkem_is_parameter_set_supported(attr_bits)) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        if (data_length != SEED_SIZE) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        *bits = attr_bits;
    } else if (type == PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY) {
        size_t key_bits = bits_from_public_key_length(data_length);
        if (key_bits == 0 || (attr_bits != 0 && attr_bits != key_bits)) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        if (!tf_psa_crypto_mlkem_is_parameter_set_supported(key_bits)) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        /* FIPS 203 §7.2 modulus check. */
        psa_status_t status =
            pqcp_to_psa_error(mlk_check_pk(key_bits, data),
                              PSA_ERROR_HARDWARE_FAILURE);
        if (status != PSA_SUCCESS) {
            return status;
        }
        *bits = key_bits;
    } else {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    if (key_buffer_size < data_length) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    memcpy(key_buffer, data, data_length);
    *key_buffer_length = data_length;
    return PSA_SUCCESS;
}

psa_status_t tf_psa_crypto_mlkem_export_public_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    uint8_t *data, size_t data_size, size_t *data_length)
{
    psa_key_type_t type = psa_get_key_type(attributes);
    size_t bits = psa_get_key_bits(attributes);

    *data_length = 0;           /* Safe default */

    if (!PSA_KEY_TYPE_IS_ML_KEM(type)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (!tf_psa_crypto_mlkem_is_parameter_set_supported(bits)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    const size_t pk_len = TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_SIZE(bits);
    if (data_size < pk_len) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    if (type == PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY) {
        if (key_buffer_size != pk_len) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        memcpy(data, key_buffer, pk_len);
        *data_length = pk_len;
        return PSA_SUCCESS;
    }

    /* Key pair: expand the seed pair and keep only ek. */
    uint8_t dk[TF_PSA_CRYPTO_PQCP_MLKEM_EXPANDED_PRIVATE_KEY_MAX_SIZE];
    size_t dk_length;
    psa_status_t status = tf_psa_crypto_mlkem_expand_seed(
        bits, key_buffer, key_buffer_size,
        data, data_size, data_length,
        dk, sizeof(dk), &dk_length);
    mbedtls_platform_zeroize(dk, sizeof(dk));
    return status;
}

psa_status_t tf_psa_crypto_mlkem_generate_key(
    const psa_key_attributes_t *attributes,
    uint8_t *key_buffer, size_t key_buffer_size, size_t *key_buffer_length)
{
    /* Safe default */
    *key_buffer_length = 0;

    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_ML_KEM_KEY_PAIR) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (!tf_psa_crypto_mlkem_is_parameter_set_supported(
            psa_get_key_bits(attributes))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (key_buffer_size < SEED_SIZE) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    /* FIPS 203 §7.1 ML-KEM.KeyGen: d and z are drawn from an approved RBG.
     * We store the seed pair; expansion happens when the key is used. */
    psa_status_t status = psa_generate_random(key_buffer, SEED_SIZE);
    if (status != PSA_SUCCESS) {
        return status;
    }

    *key_buffer_length = SEED_SIZE;
    return PSA_SUCCESS;
}

psa_status_t tf_psa_crypto_mlkem_encapsulate(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    psa_algorithm_t alg,
    uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length,
    uint8_t *shared_secret, size_t shared_secret_size,
    size_t *shared_secret_length)
{
    psa_key_type_t type = psa_get_key_type(attributes);
    size_t bits = psa_get_key_bits(attributes);
    psa_status_t status = PSA_ERROR_CORRUPTION_DETECTED;
    uint8_t m[ENCAPS_RANDOM_SIZE];
    uint8_t ss[PSA_MLKEM_SHARED_SECRET_SIZE];
    uint8_t ek_buf[TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_MAX_SIZE];
    uint8_t dk[TF_PSA_CRYPTO_PQCP_MLKEM_EXPANDED_PRIVATE_KEY_MAX_SIZE];
    const uint8_t *ek = key_buffer;
    size_t ek_length = key_buffer_size;

    *ciphertext_length = 0;
    *shared_secret_length = 0;

    if (alg != PSA_ALG_ML_KEM) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (!PSA_KEY_TYPE_IS_ML_KEM(type)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (!tf_psa_crypto_mlkem_is_parameter_set_supported(bits)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (ciphertext_size < PSA_MLKEM_CIPHERTEXT_SIZE(bits) ||
        shared_secret_size < PSA_MLKEM_SHARED_SECRET_SIZE) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    if (type == PSA_KEY_TYPE_ML_KEM_KEY_PAIR) {
        size_t dk_length;
        status = tf_psa_crypto_mlkem_expand_seed(bits,
                                                 key_buffer, key_buffer_size,
                                                 ek_buf, sizeof(ek_buf), &ek_length,
                                                 dk, sizeof(dk), &dk_length);
        if (status != PSA_SUCCESS) {
            goto exit;
        }
        ek = ek_buf;
    }

    /* FIPS 203 §7.2 ML-KEM.Encaps: m is drawn from an approved RBG. */
    status = psa_generate_random(m, sizeof(m));
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    status = tf_psa_crypto_mlkem_encapsulate_derand(bits, ek, ek_length, m,
                                                    ciphertext, ciphertext_size,
                                                    ciphertext_length, ss);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    memcpy(shared_secret, ss, sizeof(ss));
    *shared_secret_length = sizeof(ss);

exit:
    mbedtls_platform_zeroize(m, sizeof(m));
    mbedtls_platform_zeroize(ss, sizeof(ss));
    mbedtls_platform_zeroize(dk, sizeof(dk));
    return status;
}

psa_status_t tf_psa_crypto_mlkem_decapsulate(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    psa_algorithm_t alg,
    const uint8_t *ciphertext, size_t ciphertext_length,
    uint8_t *shared_secret, size_t shared_secret_size,
    size_t *shared_secret_length)
{
    size_t bits = psa_get_key_bits(attributes);
    psa_status_t status = PSA_ERROR_CORRUPTION_DETECTED;
    uint8_t ss[PSA_MLKEM_SHARED_SECRET_SIZE];
    uint8_t ek[TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_MAX_SIZE];
    uint8_t dk[TF_PSA_CRYPTO_PQCP_MLKEM_EXPANDED_PRIVATE_KEY_MAX_SIZE];
    size_t ek_length, dk_length;

    *shared_secret_length = 0;

    if (alg != PSA_ALG_ML_KEM) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (psa_get_key_type(attributes) != PSA_KEY_TYPE_ML_KEM_KEY_PAIR) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (!tf_psa_crypto_mlkem_is_parameter_set_supported(bits)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (ciphertext_length != PSA_MLKEM_CIPHERTEXT_SIZE(bits)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (shared_secret_size < PSA_MLKEM_SHARED_SECRET_SIZE) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    status = tf_psa_crypto_mlkem_expand_seed(bits,
                                             key_buffer, key_buffer_size,
                                             ek, sizeof(ek), &ek_length,
                                             dk, sizeof(dk), &dk_length);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    status = tf_psa_crypto_mlkem_decapsulate_expanded(bits, dk, dk_length,
                                                      ciphertext, ciphertext_length,
                                                      ss);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    memcpy(shared_secret, ss, sizeof(ss));
    *shared_secret_length = sizeof(ss);

exit:
    mbedtls_platform_zeroize(ss, sizeof(ss));
    mbedtls_platform_zeroize(dk, sizeof(dk));
    return status;
}

#endif /* MBEDTLS_PSA_CRYPTO_C && TF_PSA_CRYPTO_PQCP_MLKEM_ENABLED */
