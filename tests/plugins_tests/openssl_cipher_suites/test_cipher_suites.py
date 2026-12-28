import pytest

from sslyze.plugins.openssl_cipher_suites.cipher_suites import retrieve_testable_cipher_suites_per_openssl_version
from sslyze.server_connectivity import TlsVersionEnum


class TestTestableCipherSuites:
    @pytest.mark.parametrize(
        "tls_version, expected_cipher_suites_count",
        [
            (TlsVersionEnum.SSL_2_0, 7),
            (TlsVersionEnum.SSL_3_0, 80),
            (TlsVersionEnum.TLS_1_0, 80),
            (TlsVersionEnum.TLS_1_1, 80),
            (TlsVersionEnum.TLS_1_2, 157),
            (TlsVersionEnum.TLS_1_3, 5),
        ],
    )
    def test_testable_cipher_suites(self, tls_version, expected_cipher_suites_count):
        cipher_suites_per_openssl_version = retrieve_testable_cipher_suites_per_openssl_version(tls_version)
        all_cipher_suites = []
        for cipher_suites in cipher_suites_per_openssl_version.values():
            all_cipher_suites.extend(cipher_suites)
        assert len({suite.name for suite in all_cipher_suites}) == len(all_cipher_suites)
        assert expected_cipher_suites_count == len(all_cipher_suites)
        for cipher_suite in all_cipher_suites:
            assert cipher_suite.name
            assert cipher_suite.key_size is not None
            assert cipher_suite.is_anonymous is not None
