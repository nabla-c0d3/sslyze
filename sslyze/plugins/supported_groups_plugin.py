from dataclasses import dataclass

from nassl.base_ssl_client import ClientCertificateRequested
from nassl.ephemeral_key_info import OpenSslGroupNameEnum, OpenSslGroupTypeEnum
from nassl.errors import OpenSSLError
from nassl.openssl_4_0_0.ssl_client import SslClient_OpenSSL_4_0_0
from nassl.tls_version_enum import TlsVersionEnum

from sslyze.connection_helpers.tls_connection import (
    NO_SHARED_CIPHER_SUITE_OR_TLS_VERSION_TLS_ERRORS,
    OpenSslVersionEnum,
)
from sslyze.errors import ServerRejectedTlsHandshake, ServerTlsConfigurationNotSupported, TlsHandshakeTimedOut
from sslyze.json.pydantic_utils import BaseModelWithOrmModeAndForbid
from sslyze.json.scan_attempt_json import ScanCommandAttemptAsJson
from sslyze.plugins.plugin_base import (
    ScanCommandCliConnector,
    ScanCommandExtraArgument,
    ScanCommandImplementation,
    ScanCommandResult,
    ScanCommandWrongUsageError,
    ScanJob,
    ScanJobResult,
)
from sslyze.server_connectivity import ServerConnectivityInfo, enable_ecdh_cipher_suites


@dataclass(frozen=True)
class SupportedGroupsScanResult(ScanCommandResult):
    """The result of testing a server for Supported Groups.
    Attributes:
        supported_elliptic_curve_groups: A list of Elliptic Curve groups that were accepted by the server, or None
            if the server does not support any cipher suite with an ECDH key exchange.
        rejected_elliptic_curve_groups: A list of Elliptic Curve groups that were rejected by the server, or None
            if the server does not support any cipher suite with an ECDH key exchange.
        supports_elliptic_curve_key_exchange: True if at least one Elliptic Curve group was accepted by the server.
        supported_finite_field_dh_groups: A list of Finite Field DH groups that were accepted by the server.
        rejected_finite_field_dh_groups: A list of Finite Field DH groups that were rejected by the server.
        supported_post_quantum_groups: A list of Post Quantum groups (hybrid and non-hybrid) that were accepted by
            the server, or None if the server does not support TLS 1.3 (PQ groups require TLS 1.3).
        rejected_post_quantum_groups: A list of Post Quantum groups that were rejected by the server, or None if
            the server does not support TLS 1.3 (PQ groups require TLS 1.3).
        supports_post_quantum_key_exchange: True if the server accepted at least one PQ/hybrid group.
    """

    # TLS 1.2 or 1.3
    supported_elliptic_curve_groups: list[OpenSslGroupNameEnum] | None
    rejected_elliptic_curve_groups: list[OpenSslGroupNameEnum] | None
    supports_elliptic_curve_key_exchange: bool

    supported_finite_field_dh_groups: list[OpenSslGroupNameEnum]
    rejected_finite_field_dh_groups: list[OpenSslGroupNameEnum]

    # TLS 1.3 only
    supported_post_quantum_groups: list[OpenSslGroupNameEnum] | None
    rejected_post_quantum_groups: list[OpenSslGroupNameEnum] | None
    supports_post_quantum_key_exchange: bool

    def __post_init__(self) -> None:
        # Sort lists by name so that the output is deterministic
        for attr_name in [
            "supported_elliptic_curve_groups",
            "rejected_elliptic_curve_groups",
            "supported_finite_field_dh_groups",
            "rejected_finite_field_dh_groups",
            "supported_post_quantum_groups",
            "rejected_post_quantum_groups",
        ]:
            attr_value = getattr(self, attr_name)
            if attr_value is not None:
                attr_value.sort()


class SupportedGroupsScanResultAsJson(BaseModelWithOrmModeAndForbid):
    supported_elliptic_curve_groups: list[OpenSslGroupNameEnum] | None
    rejected_elliptic_curve_groups: list[OpenSslGroupNameEnum] | None
    supports_elliptic_curve_key_exchange: bool

    supported_finite_field_dh_groups: list[OpenSslGroupNameEnum]
    rejected_finite_field_dh_groups: list[OpenSslGroupNameEnum]

    supported_post_quantum_groups: list[OpenSslGroupNameEnum] | None
    rejected_post_quantum_groups: list[OpenSslGroupNameEnum] | None
    supports_post_quantum_key_exchange: bool


assert SupportedGroupsScanResult.__doc__
SupportedGroupsScanResultAsJson.__doc__ = SupportedGroupsScanResult.__doc__


class SupportedGroupsScanAttemptAsJson(ScanCommandAttemptAsJson):
    result: SupportedGroupsScanResultAsJson | None


class _SupportedGroupsCliConnector(ScanCommandCliConnector[SupportedGroupsScanResult, None]):
    _cli_option = "supported_groups"
    _cli_description = (
        "Test a server for Supported Groups, including Post-Quantum/Hybrid key exchange and Elliptic Curve groups."
    )

    @staticmethod
    def _groups_to_text(groups: list[OpenSslGroupNameEnum]) -> str:
        return ", ".join(groups) if groups else "None"

    @classmethod
    def result_to_console_output(cls, result: SupportedGroupsScanResult) -> list[str]:
        result_as_txt = [cls._format_title("Supported Groups")]

        # Output for PQ groups
        if result.supported_post_quantum_groups is None:
            result_as_txt.append(
                cls._format_field(
                    "Post-Quantum Key Exchange:",
                    "VULNERABLE - TLS 1.3 is not supported but Post-Quantum/hybrid key exchange requires TLS 1.3. Server is NOT protected against 'harvest now, decrypt later' attacks.",
                )
            )
        elif not result.supported_post_quantum_groups:
            result_as_txt.append(
                cls._format_field(
                    "Post-Quantum Key Exchange:",
                    "VULNERABLE - Server does not support any Post-Quantum/hybrid key exchange groups. It is NOT protected against 'harvest now, decrypt later' attacks.",
                )
            )
            assert result.rejected_post_quantum_groups is not None, "Should never happen"
            result_as_txt.append(
                cls._format_field(
                    "Rejected Post-Quantum groups:", cls._groups_to_text(result.rejected_post_quantum_groups)
                )
            )
        else:
            result_as_txt.append(
                cls._format_field(
                    "Post-Quantum Key Exchange:",
                    "OK - Server supports at least one Post-Quantum/hybrid key exchange group. Connections that use such groups are protected against 'harvest now, decrypt later' attacks.",
                )
            )
            result_as_txt.append(
                cls._format_field(
                    "Supported Post-Quantum groups:", cls._groups_to_text(result.supported_post_quantum_groups)
                )
            )
            assert result.rejected_post_quantum_groups is not None, "Should never happen"
            result_as_txt.append(
                cls._format_field(
                    "Rejected Post-Quantum groups:", cls._groups_to_text(result.rejected_post_quantum_groups)
                )
            )
        result_as_txt.append("")

        # Output for EC groups
        if not result.supported_elliptic_curve_groups and result.supports_post_quantum_key_exchange:
            # Not supporting EC groups is not an issue when the server supports PQ/hybrid key exchange instead
            result_as_txt.append(
                cls._format_field(
                    "Elliptic Curve Key Exchange:",
                    "OK - Not supported, but the server supports Post-Quantum/hybrid key exchange instead.",
                )
            )
            if result.rejected_elliptic_curve_groups:
                result_as_txt.append(
                    cls._format_field(
                        "Rejected Elliptic Curve groups:", cls._groups_to_text(result.rejected_elliptic_curve_groups)
                    )
                )
        elif result.supported_elliptic_curve_groups is None:
            result_as_txt.append(
                cls._format_field(
                    "Elliptic Curve Key Exchange:",
                    "VULNERABLE - The server does not support any cipher suites with an ECDH key exchange.",
                )
            )
        elif not result.supported_elliptic_curve_groups:
            result_as_txt.append(
                cls._format_field(
                    "Elliptic Curve Key Exchange:", "VULNERABLE - The server does not support any Elliptic Curve group."
                )
            )
            assert result.rejected_elliptic_curve_groups is not None, "Should never happen"
            result_as_txt.append(
                cls._format_field(
                    "Rejected Elliptic Curve groups:", cls._groups_to_text(result.rejected_elliptic_curve_groups)
                )
            )
        else:
            result_as_txt.append(
                cls._format_field(
                    "Elliptic Curve Key Exchange:", "OK - The server supports at least one Elliptic Curve group."
                )
            )
            result_as_txt.append(
                cls._format_field(
                    "Supported Elliptic Curve groups:", cls._groups_to_text(result.supported_elliptic_curve_groups)
                )
            )
            assert result.rejected_elliptic_curve_groups is not None, "Should never happen"
            result_as_txt.append(
                cls._format_field(
                    "Rejected Elliptic Curve groups:", cls._groups_to_text(result.rejected_elliptic_curve_groups)
                )
            )
        result_as_txt.append("")

        # FFDH output
        result_as_txt.append(
            cls._format_field(
                "Supported Finite Field DH groups:", cls._groups_to_text(result.supported_finite_field_dh_groups)
            )
        )
        result_as_txt.append(
            cls._format_field(
                "Rejected Finite Field DH groups:", cls._groups_to_text(result.rejected_finite_field_dh_groups)
            )
        )

        return result_as_txt


class SupportedGroupsImplementation(ScanCommandImplementation[SupportedGroupsScanResult, None]):
    """Test a server for Supported Groups, including Post-Quantum/Hybrid key exchange and Elliptic Curve groups."""

    cli_connector_cls = _SupportedGroupsCliConnector

    @classmethod
    def scan_jobs_for_scan_command(
        cls, server_info: ServerConnectivityInfo, extra_arguments: ScanCommandExtraArgument | None = None
    ) -> list[ScanJob]:
        if extra_arguments:
            raise ScanCommandWrongUsageError("This plugin does not take extra arguments")

        highest_tls_version_supported = server_info.tls_probing_result.highest_tls_version_supported
        if highest_tls_version_supported.value < TlsVersionEnum.TLS_1_0.value:
            # Nothing to test: the server does not support any usable TLS version
            return []

        # Figure out the groups and corresponding TLS versions to test for
        groups_to_test_per_tls_version: dict[TlsVersionEnum, set[OpenSslGroupNameEnum]]
        if highest_tls_version_supported.value < TlsVersionEnum.TLS_1_3.value:
            # The server does not support TLS 1.3
            # So some TLS 1.3-only groups (like PQ/hybrid groups) cannot be tested
            # Test all TLS 1.0-1.2 groups
            groups_to_test_per_tls_version = {
                highest_tls_version_supported: OpenSslGroupNameEnum.get_supported_by_tls_version(
                    highest_tls_version_supported
                )
            }

        else:
            # The server does support TLS 1.3 : we test as many groups as possible on TLS 1.3, and the rest on TLS 1.2
            #  (so we assume the server supports TLS 1.2 as well)
            all_tls_1_3_groups = OpenSslGroupNameEnum.get_supported_by_tls_version(TlsVersionEnum.TLS_1_3)
            all_tls_1_2_groups = OpenSslGroupNameEnum.get_supported_by_tls_version(TlsVersionEnum.TLS_1_2)
            groups_to_test_per_tls_version = {
                TlsVersionEnum.TLS_1_3: all_tls_1_3_groups,
                TlsVersionEnum.TLS_1_2: all_tls_1_2_groups - all_tls_1_3_groups,
            }

        # Don't scan for EC groups if not ECDH cipher suites are supported
        is_ec_supported = server_info.tls_probing_result.supports_ecdh_key_exchange

        # Split the groups into batches that can be offered together
        all_batches: list[tuple[TlsVersionEnum, list[OpenSslGroupNameEnum]]] = []
        for tls_version, groups in groups_to_test_per_tls_version.items():
            # EC groups are tested with ECDH cipher suites, so they are tested in a separate batch
            ec_groups = sorted(group for group in groups if group.get_type() == OpenSslGroupTypeEnum.ELLIPTIC_CURVE)
            if is_ec_supported:
                all_batches.append((tls_version, ec_groups))

            other_groups = sorted(group for group in groups if group.get_type() != OpenSslGroupTypeEnum.ELLIPTIC_CURVE)
            all_batches.append((tls_version, other_groups))

        # Run one job per batch of groups to test for; we test them in batches (instead of one by one) to reduce the
        #  number of connections needed. See also https://github.com/nabla-c0d3/sslyze/issues/718
        return [
            ScanJob(
                function_to_call=_find_groups_accepted_by_server, function_arguments=[server_info, tls_version, batch]
            )
            for tls_version, batch in all_batches
            if batch
        ]

    @classmethod
    def result_for_completed_scan_jobs(
        cls, server_info: ServerConnectivityInfo, scan_job_results: list[ScanJobResult]
    ) -> SupportedGroupsScanResult:
        all_group_results: list[_SupportedGroupResult] = []
        for job in scan_job_results:
            all_group_results.extend(job.get_result())
        all_ec_grp_results = [r for r in all_group_results if r.group.get_type() == OpenSslGroupTypeEnum.ELLIPTIC_CURVE]
        all_ffdh_grp_results = [
            r for r in all_group_results if r.group.get_type() == OpenSslGroupTypeEnum.FINITE_FIELD_DH
        ]
        all_pq_grp_results = [
            r
            for r in all_group_results
            if r.group.get_type() in (OpenSslGroupTypeEnum.POST_QUANTUM, OpenSslGroupTypeEnum.POST_QUANTUM_HYBRID)
        ]

        supported_elliptic_curve_groups: list[OpenSslGroupNameEnum] | None
        rejected_elliptic_curve_groups: list[OpenSslGroupNameEnum] | None
        does_server_support_ec = server_info.tls_probing_result.supports_ecdh_key_exchange
        if does_server_support_ec:
            supported_elliptic_curve_groups = [r.group for r in all_ec_grp_results if r.was_accepted_by_server]
            rejected_elliptic_curve_groups = [r.group for r in all_ec_grp_results if not r.was_accepted_by_server]
        else:
            supported_elliptic_curve_groups = None
            rejected_elliptic_curve_groups = None

        supported_post_quantum_groups: list[OpenSslGroupNameEnum] | None
        rejected_post_quantum_groups: list[OpenSslGroupNameEnum] | None
        does_server_support_tls_1_3 = (
            server_info.tls_probing_result.highest_tls_version_supported.value >= TlsVersionEnum.TLS_1_3.value
        )
        if does_server_support_tls_1_3:
            supported_post_quantum_groups = [r.group for r in all_pq_grp_results if r.was_accepted_by_server]
            rejected_post_quantum_groups = [r.group for r in all_pq_grp_results if not r.was_accepted_by_server]
        else:
            supported_post_quantum_groups = None
            rejected_post_quantum_groups = None

        return SupportedGroupsScanResult(
            supported_elliptic_curve_groups=supported_elliptic_curve_groups,
            rejected_elliptic_curve_groups=rejected_elliptic_curve_groups,
            supports_elliptic_curve_key_exchange=bool(supported_elliptic_curve_groups),
            supported_finite_field_dh_groups=[r.group for r in all_ffdh_grp_results if r.was_accepted_by_server],
            rejected_finite_field_dh_groups=[r.group for r in all_ffdh_grp_results if not r.was_accepted_by_server],
            supported_post_quantum_groups=supported_post_quantum_groups,
            rejected_post_quantum_groups=rejected_post_quantum_groups,
            supports_post_quantum_key_exchange=bool(supported_post_quantum_groups),
        )


@dataclass(frozen=True)
class _SupportedGroupResult:
    group: OpenSslGroupNameEnum
    was_accepted_by_server: bool


def _find_groups_accepted_by_server(
    server_info: ServerConnectivityInfo, tls_version: TlsVersionEnum, groups: list[OpenSslGroupNameEnum]
) -> list[_SupportedGroupResult]:
    """Test multiple groups, which must all be EC groups or all be non-EC groups, using as few connections as possible.

    All the groups are offered at once, then the one picked by the server is removed, and so on until the server does
    not pick any of the remaining ones. Connections are opened one at a time.
    See also https://github.com/nabla-c0d3/sslyze/issues/718.
    """
    try:
        picked_group = _connect_with_groups(server_info, tls_version, groups)

    except _NoGroupPicked:
        return [_SupportedGroupResult(group=group, was_accepted_by_server=False) for group in groups]

    except _InconclusiveHandshake:
        if len(groups) == 1:
            # The server did not pick the group
            return [_SupportedGroupResult(group=groups[0], was_accepted_by_server=False)]

        # Test the groups one by one
        individual_results = []
        for group in groups:
            individual_results.extend(_find_groups_accepted_by_server(server_info, tls_version, [group]))
        return individual_results

    # If we get here, the server picked one of the groups
    all_results = [_SupportedGroupResult(group=picked_group, was_accepted_by_server=True)]

    # Test the remaining groups, if any
    remaining_groups = [group for group in groups if group != picked_group]
    if remaining_groups:
        remaining_groups_results = _find_groups_accepted_by_server(server_info, tls_version, remaining_groups)
        all_results.extend(remaining_groups_results)

    return all_results


class _NoGroupPicked(Exception):
    """Raised when the server did not pick any of the groups that were offered."""


class _InconclusiveHandshake(Exception):
    """Raised when the handshake failed for a reason that may not be related to the groups that were offered."""


# Errors that can be triggered by some servers when they don't support the curves offered by the client
_UNSUPPORTED_CURVE_OPENSSL_ERRORS = [
    # https://github.com/nabla-c0d3/sslyze/issues/466
    "ossl_statem_client_read_transition:unexpected message",
    # https://github.com/nabla-c0d3/sslyze/issues/490
    "sslv3 alert unexpected message",
    # https://github.com/nabla-c0d3/sslyze/issues/490 and https://github.com/nabla-c0d3/sslyze/issues/579
    "wrong curve",
]


def _connect_with_groups(
    server_info: ServerConnectivityInfo, tls_version: TlsVersionEnum, groups: list[OpenSslGroupNameEnum]
) -> OpenSslGroupNameEnum:
    """Offer all the groups to the server and return the one it picked."""
    ssl_connection = server_info.get_preconfigured_tls_connection(
        override_tls_version=tls_version,
        # Only the 4.0.0 client has support for the PQ groups
        openssl_version=OpenSslVersionEnum.OPENSSL_4_0_0,
    )
    assert isinstance(ssl_connection.ssl_client, SslClient_OpenSSL_4_0_0), "Should never happen"

    if groups[0].get_type() == OpenSslGroupTypeEnum.ELLIPTIC_CURVE:
        # Only offer ECDH cipher suites, so that the server has to use one of the EC groups
        enable_ecdh_cipher_suites(tls_version, ssl_connection.ssl_client)
    ssl_connection.ssl_client.set_groups_list(groups)

    try:
        ssl_connection.connect()

    except ClientCertificateRequested:
        # The server sent its key exchange parameters, if any, before requesting a client certificate
        pass

    except ServerTlsConfigurationNotSupported:
        # The server sent DH parameters that are too weak for OpenSSL (DH key too small), so it did not use any of the
        # offered FFDH groups
        raise _NoGroupPicked()

    except (ServerRejectedTlsHandshake, TlsHandshakeTimedOut) as e:
        if e.error_message in NO_SHARED_CIPHER_SUITE_OR_TLS_VERSION_TLS_ERRORS:
            raise _NoGroupPicked()
        # Inconclusive error (network glitch, server that cannot handle a large client hello, etc.)
        raise _InconclusiveHandshake()

    except OpenSSLError as e:
        if any(error in e.args[0] for error in _UNSUPPORTED_CURVE_OPENSSL_ERRORS):
            raise _InconclusiveHandshake()
        else:
            # Unknown OpenSSL error -> crash SSLyze
            raise

    finally:
        ssl_connection.close()

    # If we get here, the server picked a key exchange -> retrieve the group it used
    try:
        negotiated_group = ssl_connection.ssl_client.get_group_name()
    except ValueError:
        # OpenSSL does not return a group when the server picked a key exchange that does not use one (such as RSA),
        # nor with TLS 1.2 and a DHE key exchange, as it does not map the server's DH parameters to an FFDH group
        # Hence the server cannot be confirmed to support any of the groups
        raise _NoGroupPicked()

    if negotiated_group not in groups:
        raise RuntimeError(f"Should never happen: negotiated group {negotiated_group} was not offered")
    return negotiated_group
