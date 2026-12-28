from dataclasses import dataclass
from operator import attrgetter
from typing import ClassVar

from sslyze.plugins.openssl_cipher_suites._cli_connector import _CipherSuitesCliConnector
from sslyze.plugins.openssl_cipher_suites._test_cipher_suite import (
    CipherSuiteAcceptedByServer,
    CipherSuiteRejectedByServer,
    find_cipher_suites_accepted_by_server,
    split_into_batches,
)
from sslyze.plugins.openssl_cipher_suites.cipher_suites import (
    CipherSuite,
    retrieve_testable_cipher_suites_per_openssl_version,
)
from sslyze.plugins.plugin_base import (
    ScanCommandExtraArgument,
    ScanCommandImplementation,
    ScanCommandResult,
    ScanCommandWrongUsageError,
    ScanJob,
    ScanJobResult,
)
from sslyze.server_connectivity import ServerConnectivityInfo, TlsVersionEnum


@dataclass(frozen=True)
class CipherSuitesScanResult(ScanCommandResult):
    """The result of testing a server for cipher suites with a specific version of SSL/TLS.

    Attributes:
        tls_version_used: The SSL/TLS version used to connect to the server.
        accepted_ciphers: The list of cipher suites supported supported by both SSLyze and the server.
        rejected_ciphers: The list of cipher suites supported by SSLyze that were rejected by the server.
    """

    tls_version_used: TlsVersionEnum
    accepted_cipher_suites: list[CipherSuiteAcceptedByServer]
    rejected_cipher_suites: list[CipherSuiteRejectedByServer]

    @property
    def is_tls_version_supported(self) -> bool:
        """Is the SSL/TLS version used to connect the server supported by it?"""
        return bool(self.accepted_cipher_suites)


class _Sslv20CliConnector(_CipherSuitesCliConnector):
    _cli_option = "sslv2"
    _cli_description = "Test a server for SSL 2.0 support."
    _title_in_output = "SSL 2.0 Cipher Suites"


class _Sslv30CliConnector(_CipherSuitesCliConnector):
    _cli_option = "sslv3"
    _cli_description = "Test a server for SSL 3.0 support."
    _title_in_output = "SSL 3.0 Cipher Suites"


class _Tlsv10CliConnector(_CipherSuitesCliConnector):
    _cli_option = "tlsv1"
    _cli_description = "Test a server for TLS 1.0 support."
    _title_in_output = "TLS 1.0 Cipher Suites"


class _Tlsv11CliConnector(_CipherSuitesCliConnector):
    _cli_option = "tlsv1_1"
    _cli_description = "Test a server for TLS 1.1 support."
    _title_in_output = "TLS 1.1 Cipher Suites"


class _Tlsv12CliConnector(_CipherSuitesCliConnector):
    _cli_option = "tlsv1_2"
    _cli_description = "Test a server for TLS 1.2 support."
    _title_in_output = "TLS 1.2 Cipher Suites"


class _Tlsv13CliConnector(_CipherSuitesCliConnector):
    _cli_option = "tlsv1_3"
    _cli_description = "Test a server for TLS 1.3 support."
    _title_in_output = "TLS 1.3 Cipher Suites"


# Keep the client hello small enough for servers and network devices that cannot handle large ones
# https://support.f5.com/csp/article/K14758
_MAX_BATCH_SIZE = 40


def _get_batches_of_cipher_suites_to_test(tls_version: TlsVersionEnum) -> list[list[CipherSuite]]:
    all_batches = []
    # Cipher suites can only be offered together if they are supported by the same version of OpenSSL
    for cipher_suites in retrieve_testable_cipher_suites_per_openssl_version(tls_version).values():
        all_batches.extend(split_into_batches(cipher_suites, _MAX_BATCH_SIZE))
    return all_batches


class _CipherSuitesScanImplementation(ScanCommandImplementation[CipherSuitesScanResult, None]):
    # The SSL version corresponding to the scan command
    _tls_version: ClassVar[TlsVersionEnum]

    @classmethod
    def scan_jobs_for_scan_command(
        cls, server_info: ServerConnectivityInfo, extra_arguments: ScanCommandExtraArgument | None = None
    ) -> list[ScanJob]:
        if extra_arguments:
            raise ScanCommandWrongUsageError("This plugin does not take extra arguments")

        # Run one job per batch of cipher suites to test for; we test them in batches (instead of one by one) to reduce
        #  the number of handshakes ie. connections needed to test all cipher suites.
        # See also https://github.com/nabla-c0d3/sslyze/issues/718
        scan_jobs = [
            ScanJob(
                function_to_call=find_cipher_suites_accepted_by_server,
                function_arguments=[server_info, cls._tls_version, batch],
            )
            for batch in _get_batches_of_cipher_suites_to_test(cls._tls_version)
        ]
        return scan_jobs

    @classmethod
    def result_for_completed_scan_jobs(
        cls, server_info: ServerConnectivityInfo, scan_job_results: list[ScanJobResult]
    ) -> CipherSuitesScanResult:
        expected_scan_jobs_count = len(_get_batches_of_cipher_suites_to_test(cls._tls_version))
        if len(scan_job_results) != expected_scan_jobs_count:
            raise RuntimeError(f"Unexpected number of scan jobs received: {scan_job_results}")

        accepted_cipher_suites = []
        rejected_cipher_suites = []
        for completed_job in scan_job_results:
            for cipher_suite_result in completed_job.get_result():
                if isinstance(cipher_suite_result, CipherSuiteAcceptedByServer):
                    accepted_cipher_suites.append(cipher_suite_result)
                elif isinstance(cipher_suite_result, CipherSuiteRejectedByServer):
                    rejected_cipher_suites.append(cipher_suite_result)
                else:
                    raise TypeError("Should never happen")

        # Sort all the lists
        accepted_cipher_suites.sort(key=attrgetter("cipher_suite.name"), reverse=True)
        rejected_cipher_suites.sort(key=attrgetter("cipher_suite.name"), reverse=True)

        # Generate the results
        return CipherSuitesScanResult(
            tls_version_used=cls._tls_version,
            accepted_cipher_suites=accepted_cipher_suites,
            rejected_cipher_suites=rejected_cipher_suites,
        )


class Sslv20ScanImplementation(_CipherSuitesScanImplementation):
    """Test a server for SSL 2.0 support."""

    cli_connector_cls = _Sslv20CliConnector
    _tls_version = TlsVersionEnum.SSL_2_0


class Sslv30ScanImplementation(_CipherSuitesScanImplementation):
    """Test a server for SSL 3.0 support."""

    cli_connector_cls = _Sslv30CliConnector
    _tls_version = TlsVersionEnum.SSL_3_0


class Tlsv10ScanImplementation(_CipherSuitesScanImplementation):
    """Test a server for TLS 1.0 support."""

    cli_connector_cls = _Tlsv10CliConnector
    _tls_version = TlsVersionEnum.TLS_1_0


class Tlsv11ScanImplementation(_CipherSuitesScanImplementation):
    """Test a server for TLS 1.1 support."""

    cli_connector_cls = _Tlsv11CliConnector
    _tls_version = TlsVersionEnum.TLS_1_1


class Tlsv12ScanImplementation(_CipherSuitesScanImplementation):
    """Test a server for TLS 1.2 support."""

    cli_connector_cls = _Tlsv12CliConnector
    _tls_version = TlsVersionEnum.TLS_1_2


class Tlsv13ScanImplementation(_CipherSuitesScanImplementation):
    """Test a server for TLS 1.3 support."""

    cli_connector_cls = _Tlsv13CliConnector
    _tls_version = TlsVersionEnum.TLS_1_3
