#!/usr/bin/env python3
"""Generate ML-KEM known-answer test cases.

Key generation: the ML-KEM sample keys shared by all Mbed TLS projects
(mbedtls_framework.asymmetric_key_data, which come from the NIST ACVP
keyGen vectors). Optionally, more keyGen vectors (including the expanded
decapsulation key) from the NIST ACVP keyGen JSON file.

Encapsulation, decapsulation and key checks: the "internalProjection.json"
file from the NIST ACVP-Server repository, which includes the expected
results:

https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.41/gen-val/json-files/ML-KEM-encapDecap-FIPS203
https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.41/gen-val/json-files/ML-KEM-keyGen-FIPS203

Usage:
    generate_mlkem_tests.py [--acvp-keygen KEYGEN_JSON] ENCAPDECAP_JSON [OUTPUT]
"""

## Copyright The Mbed TLS Contributors
## SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later

import argparse
import json
import sys
from typing import Dict, Iterator, List

import maintainer_scripts_path # pylint: disable=unused-import
from mbedtls_framework.asymmetric_key_data import ASYMMETRIC_KEY_DATA

# Number of test cases to take from each group of algorithm functional tests.
# The validation tests (VAL) are small groups and we take all of them.
AFT_PER_GROUP = 4

def hexstr(value: str) -> str:
    return '"' + value.lower() + '"'

def bits_of(parameter_set: str) -> int:
    assert parameter_set.startswith('ML-KEM-')
    return int(parameter_set[len('ML-KEM-'):])

def test_case(description: str, bits: int,
              function: str, args: List[str]) -> str:
    return '\n'.join([
        description,
        'depends_on:TF_PSA_CRYPTO_PQCP_MLKEM_{}_ENABLED'.format(bits),
        ':'.join([function, str(bits)] + args),
        ''
    ])

def gen_sample_keys() -> Iterator[str]:
    """Key generation KATs from the framework's ML-KEM sample keys."""
    pairs = ASYMMETRIC_KEY_DATA['PSA_KEY_TYPE_ML_KEM_KEY_PAIR']
    publics = ASYMMETRIC_KEY_DATA['PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY']
    for bits in sorted(pairs):
        seed, ek = pairs[bits], publics[bits]
        yield test_case(
            'ML-KEM-{} sample key (framework asymmetric_key_data)'.format(bits),
            bits, 'sample_key_kat',
            [hexstr(seed.hex()), hexstr(ek.hex())])

def gen_keygen(data: Dict) -> Iterator[str]:
    for group in data['testGroups']:
        bits = bits_of(group['parameterSet'])
        for test in group['tests'][:AFT_PER_GROUP]:
            yield test_case(
                'ML-KEM-{} keygen ACVP tcId {}'.format(bits, test['tcId']),
                bits, 'keygen_kat',
                [hexstr(test['d'] + test['z']),
                 hexstr(test['ek']), hexstr(test['dk'])])

def gen_encap_decap(data: Dict) -> Iterator[str]:
    for group in data['testGroups']:
        bits = bits_of(group['parameterSet'])
        function = group['function']
        tests = group['tests']
        if function == 'encapsulation':
            for test in tests[:AFT_PER_GROUP]:
                yield test_case(
                    'ML-KEM-{} encapsulation ACVP tcId {}'.format(bits, test['tcId']),
                    bits, 'encaps_kat',
                    [hexstr(test['ek']), hexstr(test['m']),
                     hexstr(test['c']), hexstr(test['k'])])
        elif function == 'decapsulation':
            for test in tests:
                yield test_case(
                    'ML-KEM-{} decapsulation ACVP tcId {} ({})'
                    .format(bits, test['tcId'], test['reason']),
                    bits, 'decaps_kat',
                    [hexstr(test['dk']), hexstr(test['c']), hexstr(test['k'])])
        elif function == 'encapsulationKeyCheck':
            for test in tests:
                status = ('PSA_SUCCESS' if test['testPassed']
                          else 'PSA_ERROR_INVALID_ARGUMENT')
                yield test_case(
                    'ML-KEM-{} encapsulation key check ACVP tcId {} ({})'
                    .format(bits, test['tcId'], test['reason']),
                    bits, 'encapsulation_key_check',
                    [hexstr(test['ek']), status])
        elif function == 'decapsulationKeyCheck':
            for test in tests:
                status = ('PSA_SUCCESS' if test['testPassed']
                          else 'PSA_ERROR_INVALID_ARGUMENT')
                yield test_case(
                    'ML-KEM-{} decapsulation key check ACVP tcId {} ({})'
                    .format(bits, test['tcId'], test['reason']),
                    bits, 'decapsulation_key_check',
                    [hexstr(test['dk']), status])
        else:
            raise ValueError('Unknown ACVP function: ' + function)

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--acvp-keygen', metavar='KEYGEN_JSON',
                        help='ML-KEM-keyGen-FIPS203 internalProjection.json '
                        '(optional: more keyGen vectors, checking the '
                        'expanded decapsulation key too)')
    parser.add_argument('encapdecap', help='ML-KEM-encapDecap-FIPS203 internalProjection.json')
    parser.add_argument('output', nargs='?',
                        default='tests/suites/test_suite_psa_crypto_mlkem.acvp.data')
    args = parser.parse_args()
    with open(args.encapdecap, encoding='utf-8') as inp:
        encapdecap = json.load(inp)
    cases = list(gen_sample_keys())
    sources = ['framework asymmetric_key_data.py (ML_KEM sample keys)']
    if args.acvp_keygen:
        with open(args.acvp_keygen, encoding='utf-8') as inp:
            keygen = json.load(inp)
        cases += list(gen_keygen(keygen))
        sources.append('NIST ACVP-Server v1.1.0.41 ML-KEM-keyGen-FIPS203 vsId {}'
                       .format(keygen['vsId']))
    cases += list(gen_encap_decap(encapdecap))
    sources.append('NIST ACVP-Server v1.1.0.41 ML-KEM-encapDecap-FIPS203 vsId {}'
                   .format(encapdecap['vsId']))
    with open(args.output, 'w', encoding='utf-8') as out:
        out.write('# Automatically generated by generate_mlkem_tests.py. Do not edit!\n')
        for source in sources:
            out.write('# Source: {}\n'.format(source))
        out.write('\n')
        out.write('\n'.join(cases))

if __name__ == '__main__':
    sys.exit(main())
