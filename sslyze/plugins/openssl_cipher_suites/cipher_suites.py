from dataclasses import dataclass, field

from nassl.base_ssl_client import TlsVersionEnum

from sslyze.connection_helpers.tls_connection import OpenSslVersionEnum
from sslyze.plugins.openssl_cipher_suites._cipher_suites_rfc_names import (
    RFC_NAME_TO_KEY_SIZE_MAPPING,
    SSLV2_OPENSSL_TO_RFC_NAMES_MAPPING,
    TLS_OPENSSL_TO_RFC_NAMES_MAPPING,
)
from sslyze.plugins.openssl_cipher_suites._testable_cipher_suites import TESTABLE_CIPHER_SUITES


@dataclass(frozen=True)
class CipherSuite:
    name: str
    is_anonymous: bool
    key_size: int

    # OpenSSL uses a different naming convention than the corresponding RFCs, and also can have multiple names for
    # the same cipher suites; to avoid duplicates we use compare=False
    openssl_name: str = field(compare=False)

    # A version of OpenSSL available in nassl that definitely supports this cipher suite
    supported_by_openssl_version: OpenSslVersionEnum = field(compare=False)


def retrieve_all_testable_cipher_suites(tls_version: TlsVersionEnum) -> frozenset[CipherSuite]:
    all_cipher_suites = set()
    for openssl_version, rfc_to_openssl_names in TESTABLE_CIPHER_SUITES[tls_version].items():
        for rfc_name, openssl_name in rfc_to_openssl_names.items():
            all_cipher_suites.add(
                CipherSuite(
                    name=rfc_name,
                    openssl_name=openssl_name,
                    is_anonymous="anon" in rfc_name,
                    key_size=RFC_NAME_TO_KEY_SIZE_MAPPING[rfc_name],
                    supported_by_openssl_version=openssl_version,
                )
            )
    return frozenset(all_cipher_suites)


def get_rfc_name(tls_version: TlsVersionEnum, openssl_name: str) -> str:
    if tls_version == TlsVersionEnum.TLS_1_3:
        # OpenSSL uses the RFC names for the TLS 1.3 cipher suites so there is nothing to convert
        return openssl_name
    elif tls_version == TlsVersionEnum.SSL_2_0:
        return SSLV2_OPENSSL_TO_RFC_NAMES_MAPPING[openssl_name]
    else:
        return TLS_OPENSSL_TO_RFC_NAMES_MAPPING[openssl_name]
