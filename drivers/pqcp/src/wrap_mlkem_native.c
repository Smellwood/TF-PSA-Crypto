/** \brief Simple integration of mlkem-native from PQCP
 *
 * Define the functions declared in wrap_mlkem_native.h.
 */
/*  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#include <tf-psa-crypto/build_info.h>

#if defined(MBEDTLS_PSA_CRYPTO_C) && defined(TF_PSA_CRYPTO_PQCP_MLKEM_ENABLED)

#include "wrap_mlkem_native.h"

/* The mlkem-native code comes with a FIPS 202 (SHA3/SHAKE) implementation,
 * which it uses by default. As with mldsa-native (see wrap_mldsa_native.c),
 * we turn the default around and have mlkem-native use our own SHA3 and
 * SHAKE (via the PSA driver wrapper layer) unless told otherwise.
 *
 * We only provide a "normal" FIPS 202 interface, not the x4 one.
 */
#if !defined(TF_PSA_CRYPTO_PQCP_OWN_SHAKE)
#  define MLK_CONFIG_FIPS202_CUSTOM_HEADER "fips202_mlkem_psa.h"
#  define MLK_CONFIG_SERIAL_FIPS202_ONLY
#endif /* !defined(TF_PSA_CRYPTO_PQCP_OWN_SHAKE) */

/* Get dependency analysis to rebuild this file if fips202_mlkem_psa.h
 * changes. It's included by mlkem_native.c through
 * MLK_CONFIG_FIPS202_CUSTOM_HEADER when we configure mlkem-native to use
 * our SHA3/SHAKE. */
#if 0
#include "fips202_mlkem_psa.h"
#endif

/* If we include multiple levels, tell the first level to include the
 * shared stuff.
 * After including the first level, we'll tell the other levels not to
 * include the shared stuff.
 */
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

/* With MLK_CONFIG_MULTILEVEL_WITH_SHARED, mlkem-native includes the
 * parameter-set-independent code for all three parameter sets (e.g.
 * the CBD3 sampler is only used by ML-KEM-512, and the d=5/d=11
 * compression functions are only used by ML-KEM-1024). Since we build
 * mlkem-native as a single compilation unit with static internal
 * functions (MLK_CONFIG_INTERNAL_API_QUALIFIER), the helpers for the
 * parameter sets that are disabled would trigger -Wunused-function.
 */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

/* Include the definitions of mlkem-native functions, one parameter set
 * (512, 768 or 1024) at a time. The function names have the prefix
 * MLK_CONFIG_NAMESPACE_PREFIX defined in pqcp-config.h, followed by
 * the parameter set, e.g. tf_psa_crypto_pqcp_mlkem768_enc_derand().
 */

#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_512_ENABLED)
#  define MLK_CONFIG_PARAMETER_SET 512
#  include "mlkem_native.c"
#  undef MLK_CONFIG_PARAMETER_SET
/* Don't include the shared code in subsequent inclusions of mlkem_native.c */
#  undef MLK_CONFIG_MULTILEVEL_WITH_SHARED
#  define MLK_CONFIG_MULTILEVEL_NO_SHARED
#endif

#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_768_ENABLED)
#  define MLK_CONFIG_PARAMETER_SET 768
#  include "mlkem_native.c"
#  undef MLK_CONFIG_PARAMETER_SET
#  undef MLK_CONFIG_MULTILEVEL_WITH_SHARED
#  if !defined(MLK_CONFIG_MULTILEVEL_NO_SHARED)
#    define MLK_CONFIG_MULTILEVEL_NO_SHARED
#  endif
#endif

#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_1024_ENABLED)
#  define MLK_CONFIG_PARAMETER_SET 1024
#  include "mlkem_native.c"
#  undef MLK_CONFIG_PARAMETER_SET
#endif

#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#endif /* MBEDTLS_PSA_CRYPTO_C && TF_PSA_CRYPTO_PQCP_MLKEM_ENABLED */
