/**
 * \file tf-psa-crypto/private/mlkem.h
 *
 * \brief Macro definitions in the ML-KEM driver.
 *
 * This header is experimental.
 * Its content are likely to be moved to other headers
 * (mostly the public headers psa/crypto_values.h and psa/crypto_sizes.h)
 * once ML-KEM is fully integrated in the API.
 */
/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef TF_PSA_CRYPTO_PRIVATE_MLKEM_H
#define TF_PSA_CRYPTO_PRIVATE_MLKEM_H

#include <psa/crypto_driver_common.h>

/* Define macros for key types and algorithms here in a private header,
 * rather than in a public header, for the same reasons as ML-DSA
 * (see tf-psa-crypto/private/mldsa.h). Notably:
 *
 * - The size macros in <psa/crypto_sizes.h> do not take ML-KEM into account.
 * - generate_psa_tests.py and the metadata tests must not pick up
 *   ML-KEM until the key types and algorithms are fully supported
 *   (PSA_WANT_xxx symbols, psa_constant_names, storage format tests).
 *
 * The values are from the PSA Certified Crypto API 1.5.0, §9.5.8 and §10.12.
 */

/** The type of an ML-KEM key pair.
 *
 * The key pair is represented as the 64-byte seed pair (d || z)
 * from FIPS 203 §7.1. This is the format used by psa_import_key()
 * and psa_export_key().
 *
 * The `bits` attribute of the key indicates the parameter set:
 * 512, 768 or 1024.
 */
#define PSA_KEY_TYPE_ML_KEM_KEY_PAIR ((psa_key_type_t) 0x7004)

/** The type of an ML-KEM public (encapsulation) key.
 *
 * The key is represented as the encapsulation key `ek` from FIPS 203 §7.1.
 *
 * The `bits` attribute of the key indicates the parameter set:
 * 512, 768 or 1024.
 */
#define PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY ((psa_key_type_t) 0x4004)

/** Whether the key type is an ML-KEM key (key pair or public key). */
#define PSA_KEY_TYPE_IS_ML_KEM(type)                                    \
    ((type) == PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY ||                        \
     (type) == PSA_KEY_TYPE_ML_KEM_KEY_PAIR)

/** The category of key-encapsulation algorithms. */
#define PSA_ALG_CATEGORY_KEY_ENCAPSULATION ((psa_algorithm_t) 0x0c000000)

/** Whether the specified algorithm is a key-encapsulation algorithm. */
#define PSA_ALG_IS_KEY_ENCAPSULATION(alg)                               \
    (((alg) & PSA_ALG_CATEGORY_MASK) == PSA_ALG_CATEGORY_KEY_ENCAPSULATION)

/** The ML-KEM key-encapsulation algorithm (FIPS 203). */
#define PSA_ALG_ML_KEM ((psa_algorithm_t) 0x0c000200)

/** The size of an ML-KEM key pair in the PSA representation,
 * which is the seed pair (d || z).
 */
#define TF_PSA_CRYPTO_PQCP_MLKEM_SEED_SIZE 64u

/** The size of an ML-KEM public (encapsulation) key.
 *
 * \param bits  The ML-KEM parameter set (512, 768 or 1024).
 * \return      The size of the public key in bytes.
 *              0 if \p bits is not a valid parameter set.
 */
#define TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_SIZE(bits)              \
    ((bits) == 512 ? 800u :                                         \
     (bits) == 768 ? 1184u :                                        \
     (bits) == 1024 ? 1568u :                                       \
     0u)

/** The maximum size of an ML-KEM public key. */
#define TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_MAX_SIZE    \
    TF_PSA_CRYPTO_PQCP_MLKEM_PUBLIC_KEY_SIZE(1024)

/** The size of an ML-KEM expanded decapsulation key `dk`
 * (FIPS 203 §7.1). This is not a PSA key format, but it is used
 * internally and in tests.
 *
 * \param bits  The ML-KEM parameter set (512, 768 or 1024).
 * \return      The size of the decapsulation key in bytes.
 *              0 if \p bits is not a valid parameter set.
 */
#define TF_PSA_CRYPTO_PQCP_MLKEM_EXPANDED_PRIVATE_KEY_SIZE(bits)    \
    ((bits) == 512 ? 1632u :                                        \
     (bits) == 768 ? 2400u :                                        \
     (bits) == 1024 ? 3168u :                                       \
     0u)

/** The maximum size of an ML-KEM expanded decapsulation key. */
#define TF_PSA_CRYPTO_PQCP_MLKEM_EXPANDED_PRIVATE_KEY_MAX_SIZE  \
    TF_PSA_CRYPTO_PQCP_MLKEM_EXPANDED_PRIVATE_KEY_SIZE(1024)

/** The size of the ciphertext ("encapsulation data") produced by ML-KEM.
 *
 * \param bits  The ML-KEM parameter set (512, 768 or 1024).
 * \return      The size of the ciphertext in bytes.
 *              0 if \p bits is not a valid parameter set.
 */
#define PSA_MLKEM_CIPHERTEXT_SIZE(bits)         \
    ((bits) == 512 ? 768u :                     \
     (bits) == 768 ? 1088u :                    \
     (bits) == 1024 ? 1568u :                   \
     0u)
#define PSA_MLKEM_CIPHERTEXT_MAX_SIZE (PSA_MLKEM_CIPHERTEXT_SIZE(1024))

/** The size of the shared secret produced by ML-KEM, in bytes. */
#define PSA_MLKEM_SHARED_SECRET_SIZE 32u

#endif /* tf-psa-crypto/private/mlkem.h */
