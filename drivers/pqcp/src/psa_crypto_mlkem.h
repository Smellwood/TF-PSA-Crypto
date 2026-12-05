/** \brief PSA driver for ML-KEM using mlkem-native
 *
 * \warning This interface is experimental. It may change or be removed
 *          without notice.
 */
/*  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef TF_PSA_CRYPTO_PSA_CRYPTO_MLKEM_H
#define TF_PSA_CRYPTO_PSA_CRYPTO_MLKEM_H

#include <psa/crypto.h>
#include <tf-psa-crypto/private/mlkem.h>

#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_ENABLED)

/** Whether the given ML-KEM parameter set is enabled in this build.
 *
 * \param bits      The ML-KEM parameter set (512, 768 or 1024).
 *
 * \return          1 if \p bits is an enabled parameter set, 0 otherwise.
 */
int tf_psa_crypto_mlkem_is_parameter_set_supported(size_t bits);

/** Import an ML-KEM key in the PSA format.
 *
 * - Key pair (#PSA_KEY_TYPE_ML_KEM_KEY_PAIR): the 64-byte seed pair
 *   (d || z). The parameter set must be given in the `bits` attribute,
 *   since it cannot be determined from the key data.
 * - Public key (#PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY): the encapsulation key
 *   `ek`. The parameter set is determined from the length of the data.
 *   The FIPS 203 §7.2 modulus check is performed on import.
 *
 * The key representation in \p key_buffer is identical to the import
 * format.
 *
 * \param[in] attributes        The key attributes. The type must be an
 *                              ML-KEM key type.
 * \param[in] data              The key data to import.
 * \param data_length           Size of \p data in bytes.
 * \param[out] key_buffer       Buffer for the key representation.
 * \param key_buffer_size       Size of \p key_buffer in bytes.
 * \param[out] key_buffer_length On success, the length of the key
 *                              representation in bytes.
 * \param[out] bits             On success, the parameter set.
 *
 * \retval #PSA_SUCCESS \emptydescription
 * \retval #PSA_ERROR_INVALID_ARGUMENT
 *         The key data is not valid for the key type or parameter set.
 * \retval #PSA_ERROR_NOT_SUPPORTED
 *         The parameter set is not supported.
 * \retval #PSA_ERROR_BUFFER_TOO_SMALL \emptydescription
 */
psa_status_t tf_psa_crypto_mlkem_import_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *data, size_t data_length,
    uint8_t *key_buffer, size_t key_buffer_size,
    size_t *key_buffer_length, size_t *bits);

/** Export the public (encapsulation) key of an ML-KEM key.
 *
 * \param[in] attributes        The key attributes. The type must be an
 *                              ML-KEM key type.
 * \param[in] key_buffer        The key representation.
 * \param key_buffer_size       Size of \p key_buffer in bytes.
 * \param[out] data             Buffer for the encapsulation key.
 * \param data_size             Size of \p data in bytes.
 * \param[out] data_length      On success, the length of the
 *                              encapsulation key in bytes.
 *
 * \retval #PSA_SUCCESS \emptydescription
 * \retval #PSA_ERROR_BUFFER_TOO_SMALL \emptydescription
 * \retval #PSA_ERROR_NOT_SUPPORTED \emptydescription
 * \retval #PSA_ERROR_INVALID_ARGUMENT
 *         The key representation is invalid (corrupted key slot).
 */
psa_status_t tf_psa_crypto_mlkem_export_public_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    uint8_t *data, size_t data_size, size_t *data_length);

/** Generate an ML-KEM key pair in the PSA format (64-byte seed pair).
 *
 * \param[in] attributes        The key attributes. The type must be
 *                              #PSA_KEY_TYPE_ML_KEM_KEY_PAIR.
 * \param[out] key_buffer       Buffer for the key representation.
 * \param key_buffer_size       Size of \p key_buffer in bytes.
 * \param[out] key_buffer_length On success, the length of the key
 *                              representation in bytes.
 *
 * \retval #PSA_SUCCESS \emptydescription
 * \retval #PSA_ERROR_NOT_SUPPORTED \emptydescription
 * \retval #PSA_ERROR_BUFFER_TOO_SMALL \emptydescription
 * \retval #PSA_ERROR_INSUFFICIENT_ENTROPY \emptydescription
 */
psa_status_t tf_psa_crypto_mlkem_generate_key(
    const psa_key_attributes_t *attributes,
    uint8_t *key_buffer, size_t key_buffer_size, size_t *key_buffer_length);

/** Encapsulate: generate a shared secret and the corresponding ciphertext.
 *
 * \param[in] attributes        The key attributes. The type must be an
 *                              ML-KEM key type (key pair or public key).
 * \param[in] key_buffer        The key representation.
 * \param key_buffer_size       Size of \p key_buffer in bytes.
 * \param alg                   The algorithm. Must be #PSA_ALG_ML_KEM.
 * \param[out] ciphertext       Buffer for the ciphertext.
 * \param ciphertext_size       Size of \p ciphertext in bytes.
 * \param[out] ciphertext_length On success, the ciphertext length in bytes.
 * \param[out] shared_secret    Buffer for the shared secret.
 * \param shared_secret_size    Size of \p shared_secret in bytes.
 * \param[out] shared_secret_length On success, the shared secret length
 *                              in bytes (always 32).
 *
 * \retval #PSA_SUCCESS \emptydescription
 * \retval #PSA_ERROR_BUFFER_TOO_SMALL \emptydescription
 * \retval #PSA_ERROR_NOT_SUPPORTED \emptydescription
 * \retval #PSA_ERROR_INVALID_ARGUMENT \emptydescription
 * \retval #PSA_ERROR_INSUFFICIENT_ENTROPY \emptydescription
 */
psa_status_t tf_psa_crypto_mlkem_encapsulate(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    psa_algorithm_t alg,
    uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length,
    uint8_t *shared_secret, size_t shared_secret_size,
    size_t *shared_secret_length);

/** Decapsulate: recover the shared secret from a ciphertext.
 *
 * As specified in FIPS 203, an invalid ciphertext of the correct length
 * is not reported as an error: the output is a pseudorandom value
 * ("implicit rejection"). A ciphertext of the wrong length is rejected
 * with #PSA_ERROR_INVALID_ARGUMENT (FIPS 203 §7.3 ciphertext type check).
 *
 * \param[in] attributes        The key attributes. The type must be
 *                              #PSA_KEY_TYPE_ML_KEM_KEY_PAIR.
 * \param[in] key_buffer        The key representation.
 * \param key_buffer_size       Size of \p key_buffer in bytes.
 * \param alg                   The algorithm. Must be #PSA_ALG_ML_KEM.
 * \param[in] ciphertext        The ciphertext.
 * \param ciphertext_length     Size of \p ciphertext in bytes.
 * \param[out] shared_secret    Buffer for the shared secret.
 * \param shared_secret_size    Size of \p shared_secret in bytes.
 * \param[out] shared_secret_length On success, the shared secret length
 *                              in bytes (always 32).
 *
 * \retval #PSA_SUCCESS \emptydescription
 * \retval #PSA_ERROR_BUFFER_TOO_SMALL \emptydescription
 * \retval #PSA_ERROR_NOT_SUPPORTED \emptydescription
 * \retval #PSA_ERROR_INVALID_ARGUMENT \emptydescription
 */
psa_status_t tf_psa_crypto_mlkem_decapsulate(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    psa_algorithm_t alg,
    const uint8_t *ciphertext, size_t ciphertext_length,
    uint8_t *shared_secret, size_t shared_secret_size,
    size_t *shared_secret_length);

/** Expand an ML-KEM seed pair (d || z) to the encapsulation key `ek`
 * and the expanded decapsulation key `dk` (ML-KEM.KeyGen_internal,
 * FIPS 203 Algorithm 16).
 *
 * This is a low-level function, mainly intended for testing.
 *
 * \param bits                  The ML-KEM parameter set.
 * \param[in] seed              The 64-byte seed pair.
 * \param seed_length           Size of \p seed in bytes. Must be 64.
 * \param[out] ek               Buffer for the encapsulation key.
 * \param ek_size               Size of \p ek in bytes.
 * \param[out] ek_length        On success, the length of \p ek in bytes.
 * \param[out] dk               Buffer for the decapsulation key.
 * \param dk_size               Size of \p dk in bytes.
 * \param[out] dk_length        On success, the length of \p dk in bytes.
 *
 * \retval #PSA_SUCCESS \emptydescription
 * \retval #PSA_ERROR_INVALID_ARGUMENT \emptydescription
 * \retval #PSA_ERROR_NOT_SUPPORTED \emptydescription
 * \retval #PSA_ERROR_BUFFER_TOO_SMALL \emptydescription
 */
psa_status_t tf_psa_crypto_mlkem_expand_seed(
    size_t bits,
    const uint8_t *seed, size_t seed_length,
    uint8_t *ek, size_t ek_size, size_t *ek_length,
    uint8_t *dk, size_t dk_size, size_t *dk_length);

/** Deterministic encapsulation (ML-KEM.Encaps_internal, FIPS 203
 * Algorithm 17), including the FIPS 203 §7.2 encapsulation key check.
 *
 * This is a low-level function, mainly intended for testing.
 *
 * \param bits                  The ML-KEM parameter set.
 * \param[in] ek                The encapsulation key.
 * \param ek_length             Size of \p ek in bytes.
 * \param[in] m                 The 32-byte randomness `m`.
 * \param[out] ciphertext       Buffer for the ciphertext.
 * \param ciphertext_size       Size of \p ciphertext in bytes.
 * \param[out] ciphertext_length On success, the ciphertext length in bytes.
 * \param[out] shared_secret    Buffer of #PSA_MLKEM_SHARED_SECRET_SIZE
 *                              bytes for the shared secret.
 *
 * \retval #PSA_SUCCESS \emptydescription
 * \retval #PSA_ERROR_INVALID_ARGUMENT \emptydescription
 * \retval #PSA_ERROR_NOT_SUPPORTED \emptydescription
 * \retval #PSA_ERROR_BUFFER_TOO_SMALL \emptydescription
 */
psa_status_t tf_psa_crypto_mlkem_encapsulate_derand(
    size_t bits,
    const uint8_t *ek, size_t ek_length,
    const uint8_t m[32],
    uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length,
    uint8_t shared_secret[PSA_MLKEM_SHARED_SECRET_SIZE]);

/** Decapsulation with an expanded decapsulation key (ML-KEM.Decaps,
 * FIPS 203 Algorithm 21), including the FIPS 203 §7.3 decapsulation key
 * check (hash check) and ciphertext length check.
 *
 * This is a low-level function, mainly intended for testing.
 *
 * \param bits                  The ML-KEM parameter set.
 * \param[in] dk                The expanded decapsulation key.
 * \param dk_length             Size of \p dk in bytes.
 * \param[in] ciphertext        The ciphertext.
 * \param ciphertext_length     Size of \p ciphertext in bytes.
 * \param[out] shared_secret    Buffer of #PSA_MLKEM_SHARED_SECRET_SIZE
 *                              bytes for the shared secret.
 *
 * \retval #PSA_SUCCESS \emptydescription
 * \retval #PSA_ERROR_INVALID_ARGUMENT \emptydescription
 * \retval #PSA_ERROR_NOT_SUPPORTED \emptydescription
 */
psa_status_t tf_psa_crypto_mlkem_decapsulate_expanded(
    size_t bits,
    const uint8_t *dk, size_t dk_length,
    const uint8_t *ciphertext, size_t ciphertext_length,
    uint8_t shared_secret[PSA_MLKEM_SHARED_SECRET_SIZE]);

#endif /* TF_PSA_CRYPTO_PQCP_MLKEM_ENABLED */

#endif /* "psa_crypto_mlkem.h" */
