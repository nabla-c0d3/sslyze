import socketserver
from collections.abc import Callable
from threading import Thread

import pytest
from nassl.ephemeral_key_info import OpenSslGroupNameEnum

from sslyze import ServerNetworkLocation
from sslyze.connection_helpers.tls_connection import SslConnection
from sslyze.errors import TlsHandshakeTimedOut
from sslyze.plugins.supported_groups_plugin import (
    SupportedGroupsImplementation,
    SupportedGroupsScanResult,
    SupportedGroupsScanResultAsJson,
)
from sslyze.server_connectivity import (
    ClientAuthRequirementEnum,
    ServerTlsProbingResult,
    TlsVersionEnum,
)
from tests.connectivity_utils import check_connectivity_to_server_and_return_info
from tests.factories import ServerConnectivityInfoFactory
from tests.markers import can_only_run_on_linux_64
from tests.openssl_server import ClientAuthConfigEnum, LegacyOpenSslServer, ModernOpenSslServer, S_Server_OpenSSL_4_0_0


class TestSupportedGroupsPluginWithOnlineServer:
    def test_full_support(self) -> None:
        # Given a server known to support TLS 1.3, ECDH cipher suites and PQ/hybrid key exchange
        server_location = ServerNetworkLocation("www.cloudflare.com", 443)
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # When scanning for supported groups, it succeeds
        result: SupportedGroupsScanResult = SupportedGroupsImplementation.scan_server(server_info)

        # And the server is reported as supporting Elliptic Curve key exchange
        assert result.supports_elliptic_curve_key_exchange
        assert result.supported_elliptic_curve_groups
        assert result.rejected_elliptic_curve_groups is not None

        # And the server is reported as supporting Post-Quantum/hybrid key exchange
        assert result.supports_post_quantum_key_exchange
        assert result.supported_post_quantum_groups is not None
        assert OpenSslGroupNameEnum.X25519MLKEM768 in result.supported_post_quantum_groups
        assert result.rejected_post_quantum_groups is not None

        # And Finite Field DH groups were tested as well
        assert result.supported_finite_field_dh_groups is not None
        assert result.rejected_finite_field_dh_groups is not None

        # And a CLI output can be generated
        cli_output = SupportedGroupsImplementation.cli_connector_cls.result_to_console_output(result)
        assert cli_output
        assert any(OpenSslGroupNameEnum.X25519MLKEM768 in line for line in cli_output)

        # And the result can be converted to JSON
        result_as_json_str = SupportedGroupsScanResultAsJson.model_validate(result).model_dump_json()
        assert OpenSslGroupNameEnum.X25519MLKEM768 in result_as_json_str

    def test_ffdh_groups(self) -> None:
        # Given a server known to support Finite Field DH groups
        server_location = ServerNetworkLocation("www.free.fr", 443)
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # When scanning for supported groups, it succeeds
        result: SupportedGroupsScanResult = SupportedGroupsImplementation.scan_server(server_info)

        # And the server is reported as supporting Finite Field DH groups
        assert result.supported_finite_field_dh_groups
        assert result.rejected_finite_field_dh_groups is not None

        # And a CLI output can be generated
        cli_output = SupportedGroupsImplementation.cli_connector_cls.result_to_console_output(result)
        assert cli_output
        assert any(OpenSslGroupNameEnum.X25519MLKEM768 in line for line in cli_output)

        # And the result can be converted to JSON
        result_as_json_str = SupportedGroupsScanResultAsJson.model_validate(result).model_dump_json()
        assert OpenSslGroupNameEnum.X25519MLKEM768 in result_as_json_str


class TestSupportedGroupsPluginWithNoUsableTlsVersion:
    def test_nothing_to_test(self) -> None:
        # Given a server that does not support any usable TLS version
        server_info = ServerConnectivityInfoFactory.create(
            tls_probing_result=ServerTlsProbingResult(
                highest_tls_version_supported=TlsVersionEnum.SSL_3_0,
                cipher_suite_supported="AES",
                client_auth_requirement=ClientAuthRequirementEnum.DISABLED,
                supports_ecdh_key_exchange=False,
            )
        )

        # When scanning for supported groups, no scan jobs are queued since there is nothing to test
        all_scan_jobs = SupportedGroupsImplementation.scan_jobs_for_scan_command(server_info)
        assert all_scan_jobs == []

        # And the result can still be generated, without making any network connection
        result = SupportedGroupsImplementation.result_for_completed_scan_jobs(server_info, [])

        # And the result reports that nothing could be tested
        assert result.supported_elliptic_curve_groups is None
        assert result.rejected_elliptic_curve_groups is None
        assert not result.supports_elliptic_curve_key_exchange

        assert result.supported_finite_field_dh_groups == []
        assert result.rejected_finite_field_dh_groups == []

        assert result.supported_post_quantum_groups is None
        assert result.rejected_post_quantum_groups is None
        assert not result.supports_post_quantum_key_exchange

        # And a CLI output can still be generated
        cli_output = SupportedGroupsImplementation.cli_connector_cls.result_to_console_output(result)
        assert cli_output

        # And the result can be converted to JSON
        result_as_json = SupportedGroupsScanResultAsJson.model_validate(result).model_dump_json()
        assert result_as_json


def _reply_with_unexpected_message_alert(client_hello: bytes) -> bytes:
    """What Java servers send when they support none of the groups offered by the client."""
    return bytes.fromhex("15 0303 0002 02 0a")


def _reply_with_hello_retry_request_for_other_group(client_hello: bytes) -> bytes:
    """What wolfSSL servers before 5.9.4 send in this case: a request to use a group that was not offered (secp256k1)."""
    if bytes.fromhex("002b 0003 02 0304") not in client_hello:
        # This is not a TLS 1.3 ClientHello
        return bytes.fromhex("15 0303 0002 02 28")  # handshake_failure

    session_id = client_hello[44:76]
    return (
        bytes.fromhex("16 0303 0058 02 000054 0303")
        + bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")  # HelloRetryRequest
        + bytes([len(session_id)])
        + session_id
        + bytes.fromhex("1301 00 000c")  # TLS_AES_128_GCM_SHA256, no compression, length of the extensions
        + bytes.fromhex("002b 0002 0304")  # supported_versions: TLS 1.3
        + bytes.fromhex("0033 0002 0016")  # key_share: secp256k1
    )


class _ServerWithFixedReply(socketserver.ThreadingTCPServer):
    """Replies to every ClientHello with the result of get_reply()."""

    daemon_threads = True

    def __init__(self, get_reply: Callable[[bytes], bytes]) -> None:
        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.sendall(get_reply(self.request.recv(4096)))
                # Wait for the client to close the connection so that it receives the reply
                while self.request.recv(4096):
                    pass

        super().__init__(("127.0.0.1", 0), Handler)

    def handle_error(self, request: object, client_address: object) -> None:
        # The client can reset the connection
        pass


class TestSupportedGroupsPluginWithUnusualRejection:
    @pytest.mark.parametrize(
        "get_reply", [_reply_with_unexpected_message_alert, _reply_with_hello_retry_request_for_other_group]
    )
    def test_groups_are_rejected(self, get_reply: Callable[[bytes], bytes]) -> None:
        # Given a TLS 1.3 server that does not send a handshake_failure alert when it supports none of the client's groups
        with _ServerWithFixedReply(get_reply) as server:
            Thread(target=server.serve_forever, daemon=True).start()
            server_info = ServerConnectivityInfoFactory.create(
                server_location=ServerNetworkLocation("localhost", server.server_address[1], "127.0.0.1"),
                tls_probing_result=ServerTlsProbingResult(
                    highest_tls_version_supported=TlsVersionEnum.TLS_1_3,
                    cipher_suite_supported="TLS_AES_128_GCM_SHA256",
                    client_auth_requirement=ClientAuthRequirementEnum.DISABLED,
                    supports_ecdh_key_exchange=True,
                ),
            )

            # When scanning for supported groups, it succeeds
            result: SupportedGroupsScanResult = SupportedGroupsImplementation.scan_server(server_info)
            server.shutdown()

        # And the groups were detected as rejected
        assert result.supported_elliptic_curve_groups == []
        assert result.rejected_elliptic_curve_groups
        assert result.supported_post_quantum_groups == []
        assert result.rejected_post_quantum_groups


@can_only_run_on_linux_64
class TestSupportedGroupsPluginWithLocalServer:
    def test_specific_elliptic_curves_supported(self) -> None:
        # Given a server that only supports specific elliptic curves
        server_curves = ["X25519", "X448", "secp384r1", "secp521r1"]
        with ModernOpenSslServer(groups=":".join(server_curves)) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When scanning for supported groups, it succeeds
            result: SupportedGroupsScanResult = SupportedGroupsImplementation.scan_server(server_info)

        # And exactly the configured curves were detected as supported, with their OpenSSL 4 group names
        assert result.supported_elliptic_curve_groups is not None
        assert {curve.lower() for curve in server_curves} == set(result.supported_elliptic_curve_groups)

    def test_uses_few_connections(self, monkeypatch) -> None:
        # Given a server that only supports specific elliptic curves
        server_curves = ["X25519", "X448", "secp384r1", "secp521r1"]
        with ModernOpenSslServer(groups=":".join(server_curves)) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # And the connections opened by the scan are counted
            connections_count = 0
            original_connect = SslConnection.connect

            def connect(ssl_connection: SslConnection, should_retry_connection: bool = True) -> None:
                nonlocal connections_count
                connections_count += 1
                original_connect(ssl_connection, should_retry_connection)

            monkeypatch.setattr(SslConnection, "connect", connect)

            # When scanning for supported groups, it succeeds
            result: SupportedGroupsScanResult = SupportedGroupsImplementation.scan_server(server_info)

        # And the configured curves were detected as supported
        assert result.supported_elliptic_curve_groups is not None
        assert {curve.lower() for curve in server_curves} == set(result.supported_elliptic_curve_groups)

        # And a lot less connections than the number of groups were needed
        assert connections_count < 10

    def test_inconclusive_error(self, monkeypatch) -> None:
        # Given a server that only supports specific elliptic curves
        server_curves = ["X25519", "X448", "secp384r1", "secp521r1"]
        with ModernOpenSslServer(groups=":".join(server_curves)) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # And the first connection of the scan fails with an inconclusive error
            connections_count = 0
            original_connect = SslConnection.connect

            def connect(ssl_connection: SslConnection, should_retry_connection: bool = True) -> None:
                nonlocal connections_count
                connections_count += 1
                if connections_count == 1:
                    raise TlsHandshakeTimedOut(
                        server_location=server_location,
                        network_configuration=server_info.network_configuration,
                        error_message="Inconclusive error",
                    )
                original_connect(ssl_connection, should_retry_connection)

            monkeypatch.setattr(SslConnection, "connect", connect)

            # When scanning for supported groups, it succeeds
            result: SupportedGroupsScanResult = SupportedGroupsImplementation.scan_server(server_info)

        # And the failed connection did not hide any supported curve
        assert result.supported_elliptic_curve_groups is not None
        assert {curve.lower() for curve in server_curves} == set(result.supported_elliptic_curve_groups)

    def test_brainpool_tls_1_3_groups_supported(self) -> None:
        # Given a TLS 1.3 server that supports the brainpool groups specific to TLS 1.3
        brainpool_tls_1_3_groups = [
            OpenSslGroupNameEnum.brainpoolP256r1tls13,
            OpenSslGroupNameEnum.brainpoolP384r1tls13,
            OpenSslGroupNameEnum.brainpoolP512r1tls13,
        ]
        # And x25519, so that the connectivity check succeeds
        with S_Server_OpenSSL_4_0_0(groups=":".join(["x25519", *brainpool_tls_1_3_groups])) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When scanning for supported groups, it succeeds
            result: SupportedGroupsScanResult = SupportedGroupsImplementation.scan_server(server_info)

        # And the brainpool TLS 1.3 groups were detected as supported
        assert result.supported_elliptic_curve_groups is not None
        assert set(brainpool_tls_1_3_groups).issubset(result.supported_elliptic_curve_groups)

    def test_tls_1_3_not_supported(self) -> None:
        # Given a server that only supports up to TLS 1.2 (no TLS 1.3)
        with LegacyOpenSslServer() as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)
            assert server_info.tls_probing_result.highest_tls_version_supported.value < TlsVersionEnum.TLS_1_3.value

            # When scanning for supported groups, it succeeds
            result: SupportedGroupsScanResult = SupportedGroupsImplementation.scan_server(server_info)

        # And PQ/hybrid key exchange is reported as not applicable, since it requires TLS 1.3
        assert result.supported_post_quantum_groups is None
        assert result.rejected_post_quantum_groups is None
        assert not result.supports_post_quantum_key_exchange

        # But Elliptic Curve and Finite Field DH groups were still tested normally
        assert result.supported_elliptic_curve_groups is not None
        assert result.supports_elliptic_curve_key_exchange
        assert result.supported_finite_field_dh_groups is not None

        # And the CLI output explains why PQ/hybrid key exchange could not be tested
        cli_output = SupportedGroupsImplementation.cli_connector_cls.result_to_console_output(result)
        assert any("TLS 1.3" in line for line in cli_output)

    def test_no_ecdh_cipher_suites_supported(self) -> None:
        # Given a server that only supports non-ECDHE cipher suites
        with LegacyOpenSslServer(openssl_cipher_string="AES128-SHA:AES256-SHA") as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)
            assert not server_info.tls_probing_result.supports_ecdh_key_exchange

            # When scanning for supported groups, it succeeds
            result: SupportedGroupsScanResult = SupportedGroupsImplementation.scan_server(server_info)

        # And Elliptic Curve key exchange is reported as not supported
        assert result.supported_elliptic_curve_groups is None
        assert result.rejected_elliptic_curve_groups is None
        assert not result.supports_elliptic_curve_key_exchange

        # But Finite Field DH groups were still tested normally
        assert result.supported_finite_field_dh_groups is not None

        # And the CLI output explains that ECDH is not supported
        cli_output = SupportedGroupsImplementation.cli_connector_cls.result_to_console_output(result)
        assert any("ECDH" in line for line in cli_output)

    def test_only_post_quantum_group_supported(self) -> None:
        # Given a TLS 1.3 server that only accepts a post-quantum/hybrid group
        with S_Server_OpenSSL_4_0_0(groups="X25519MLKEM768", should_only_support_tls_1_3=True) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When scanning for supported groups, it succeeds
            result: SupportedGroupsScanResult = SupportedGroupsImplementation.scan_server(server_info)

        # And only the post-quantum/hybrid group was detected as supported
        assert result.supported_post_quantum_groups == [OpenSslGroupNameEnum.X25519MLKEM768]
        assert not result.supports_elliptic_curve_key_exchange
        assert not result.supported_finite_field_dh_groups

        # And the CLI output does not report the lack of Elliptic Curve groups as a problem
        cli_output = SupportedGroupsImplementation.cli_connector_cls.result_to_console_output(result)
        ec_lines = [line for line in cli_output if "Elliptic Curve Key Exchange:" in line]
        assert len(ec_lines) == 1
        assert "VULNERABLE" not in ec_lines[0]
        assert "OK" in ec_lines[0]

    def test_client_certificate_requested(self) -> None:
        # Given a server that requires client authentication
        with ModernOpenSslServer(client_auth_config=ClientAuthConfigEnum.REQUIRED) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )

            # And sslyze does NOT provide a client certificate
            server_info = check_connectivity_to_server_and_return_info(server_location)
            assert server_info.tls_probing_result.client_auth_requirement == ClientAuthRequirementEnum.REQUIRED

            # When scanning for supported groups, it still succeeds despite the missing client certificate
            result: SupportedGroupsScanResult = SupportedGroupsImplementation.scan_server(server_info)

        # And Elliptic Curve groups are still correctly detected: the key exchange completes before the server
        # asks for (and sslyze fails to provide) a client certificate
        assert result.supports_elliptic_curve_key_exchange
        assert result.supported_elliptic_curve_groups
        assert result.rejected_elliptic_curve_groups is not None

        # And a CLI output can be generated
        cli_output = SupportedGroupsImplementation.cli_connector_cls.result_to_console_output(result)
        assert cli_output

        # And the result can be converted to JSON
        result_as_json = SupportedGroupsScanResultAsJson.model_validate(result).model_dump_json()
        assert result_as_json
