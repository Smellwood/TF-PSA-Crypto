/** \brief Simple integration of mlkem-native from PQCP
 *
 * Declare the functions defined in wrap_mlkem_native.c.
 */
/*  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */

#ifndef TF_PSA_CRYPTO_WRAP_MLKEM_NATIVE_H
#define TF_PSA_CRYPTO_WRAP_MLKEM_NATIVE_H

#include <tf-psa-crypto/build_info.h>

#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_ENABLED)

/* The mlkem-native config file defines options that apply to all
 * parameter sets. It is included both when building code that uses
 * mlkem-native (via wrap_mlkem_native.h) and when building mlkem-native
 * itself (via wrap_mlkem_native.c). */
#define MLK_CONFIG_FILE "pqcp-config.h"

/* Include the declarations of mlkem-native functions, one parameter set
 * (512, 768 or 1024) at a time. The function names have the prefix
 * MLK_CONFIG_NAMESPACE_PREFIX defined in pqcp-config.h, followed by
 * the parameter set, e.g. tf_psa_crypto_pqcp_mlkem768_enc_derand().
 *
 * As documented in mlkem_native.h, we need to #undef its include guard
 * MLK_H after each inclusion to allow including it once per parameter set.
 */

#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_512_ENABLED)
#  define MLK_CONFIG_PARAMETER_SET 512
#  include "mlkem_native.h"
#  undef MLK_CONFIG_PARAMETER_SET
#  undef MLK_H
#endif

#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_768_ENABLED)
#  define MLK_CONFIG_PARAMETER_SET 768
#  include "mlkem_native.h"
#  undef MLK_CONFIG_PARAMETER_SET
#  undef MLK_H
#endif

#if defined(TF_PSA_CRYPTO_PQCP_MLKEM_1024_ENABLED)
#  define MLK_CONFIG_PARAMETER_SET 1024
#  include "mlkem_native.h"
#  undef MLK_CONFIG_PARAMETER_SET
#  undef MLK_H
#endif

#endif  /* TF_PSA_CRYPTO_PQCP_MLKEM_ENABLED */

#endif /* <wrap_mlkem_native.h> */
