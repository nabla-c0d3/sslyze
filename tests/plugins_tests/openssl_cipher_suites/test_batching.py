import ssl
from collections.abc import Callable

import pytest

from sslyze.connection_helpers.tls_connection import SslConnection
from sslyze.errors import ServerRejectedTlsHandshake, TlsHandshakeTimedOut
from sslyze.plugins.openssl_cipher_suites.implementation import Tlsv12ScanImplementation
from sslyze.server_setting import ServerNetworkLocation
from tests.connectivity_utils import check_connectivity_to_server_and_return_info
from tests.markers import can_only_run_on_linux_64
from tests.openssl_server import ClientAuthConfigEnum, LegacyOpenSslServer
from tests.python_tls_server import PythonTlsServer

_CIPHER_STRING = "AES128-SHA:AES256-SHA:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA"
_EXPECTED_CIPHER_SUITES = {
    "TLS_RSA_WITH_AES_128_CBC_SHA",
    "TLS_RSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
}


class _ConnectionsRecorder:
    """Count the connections opened by the scan, and optionally make some of them fail."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.count = 0
        self.should_fail: Callable[[SslConnection], bool] = lambda _: False
        self.error_cls: type[ServerRejectedTlsHandshake | TlsHandshakeTimedOut] = TlsHandshakeTimedOut
        self.error_message = "Inconclusive error"
        original_connect = SslConnection.connect

        def connect(ssl_connection: SslConnection, should_retry_connection: bool = True) -> None:
            self.count += 1
            if self.should_fail(ssl_connection):
                raise self.error_cls(
                    server_location=ssl_connection._server_location,
                    network_configuration=ssl_connection._network_configuration,
                    error_message=self.error_message,
                )
            original_connect(ssl_connection, should_retry_connection)

        monkeypatch.setattr(SslConnection, "connect", connect)


class TestCipherSuitesBatchingWithPythonServer:
    def test_uses_few_connections(self, monkeypatch) -> None:
        # Given a server that supports a few cipher suites
        with PythonTlsServer(cipher_string=_CIPHER_STRING, maximum_tls_version=ssl.TLSVersion.TLSv1_2) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)
            connections = _ConnectionsRecorder(monkeypatch)

            # When scanning for cipher suites, it succeeds
            result = Tlsv12ScanImplementation.scan_server(server_info)

        # The expected cipher suites were flagged as accepted
        accepted = [accepted.cipher_suite.name for accepted in result.accepted_cipher_suites]
        rejected = [rejected.cipher_suite.name for rejected in result.rejected_cipher_suites]
        assert set(accepted) == _EXPECTED_CIPHER_SUITES

        # And each cipher suite was tested, only once
        assert len(accepted) + len(rejected) == len(set(accepted + rejected)) == 157

        # And a lot less connections than the number of cipher suites to test for were needed
        assert connections.count < 20


@can_only_run_on_linux_64
class TestCipherSuitesBatching:
    @pytest.mark.parametrize("error_cls", [ServerRejectedTlsHandshake, TlsHandshakeTimedOut])
    def test_large_client_hello_not_supported(self, monkeypatch, error_cls) -> None:
        # Given a server that cannot handle client hellos with too many cipher suites
        with LegacyOpenSslServer(openssl_cipher_string=_CIPHER_STRING) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)
            connections = _ConnectionsRecorder(monkeypatch)
            connections.error_cls = error_cls
            connections.should_fail = lambda conn: len(_get_tls_1_2_ciphers(conn)) > 10

            # When scanning for cipher suites, it succeeds
            result = Tlsv12ScanImplementation.scan_server(server_info)

        # And the supported cipher suites were still detected
        accepted = [accepted.cipher_suite.name for accepted in result.accepted_cipher_suites]
        rejected = [rejected.cipher_suite.name for rejected in result.rejected_cipher_suites]
        assert set(accepted) == _EXPECTED_CIPHER_SUITES

        # And each cipher suite was only returned once
        assert len(accepted) + len(rejected) == len(set(accepted + rejected)) == 157

    def test_intermittent_error(self, monkeypatch) -> None:
        # Given a server for which some connections randomly fail
        with LegacyOpenSslServer(openssl_cipher_string=_CIPHER_STRING) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)
            connections = _ConnectionsRecorder(monkeypatch)
            connections.should_fail = lambda _: connections.count in (1, 8)

            # When scanning for cipher suites, it succeeds
            result = Tlsv12ScanImplementation.scan_server(server_info)

        # And the failed connections did not hide any supported cipher suite
        accepted = [accepted.cipher_suite.name for accepted in result.accepted_cipher_suites]
        assert set(accepted) == _EXPECTED_CIPHER_SUITES

    def test_handshake_fails_with_one_cipher_suite(self, monkeypatch) -> None:
        # Given a misconfigured server for which the handshake fails whenever it picks a specific cipher suite
        with LegacyOpenSslServer(openssl_cipher_string=_CIPHER_STRING) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)
            connections = _ConnectionsRecorder(monkeypatch)
            connections.error_cls = ServerRejectedTlsHandshake
            connections.error_message = "Server returned wrong certificate type"
            connections.should_fail = lambda conn: "AES256-SHA" in _get_tls_1_2_ciphers(conn)

            # When scanning for cipher suites, it succeeds
            result = Tlsv12ScanImplementation.scan_server(server_info)

        # And only that cipher suite was rejected; the other ones offered with it were still detected
        accepted = [accepted.cipher_suite.name for accepted in result.accepted_cipher_suites]
        assert set(accepted) == _EXPECTED_CIPHER_SUITES - {"TLS_RSA_WITH_AES_256_CBC_SHA"}

        # And the error was only attributed to that cipher suite, and not to the other ones offered with it
        #  as part of the same batch
        assert [
            rejected.cipher_suite.name
            for rejected in result.rejected_cipher_suites
            if rejected.error_message == "Server returned wrong certificate type"
        ] == ["TLS_RSA_WITH_AES_256_CBC_SHA"]

    def test_client_auth_required(self) -> None:
        # Given a TLS 1.2 server that requires client authentication, and no client certificate is supplied by SSLyze
        with LegacyOpenSslServer(
            openssl_cipher_string=_CIPHER_STRING, client_auth_config=ClientAuthConfigEnum.REQUIRED
        ) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When scanning for cipher suites, it succeeds
            result = Tlsv12ScanImplementation.scan_server(server_info)

        # And all the supported cipher suites were detected
        accepted = [accepted.cipher_suite.name for accepted in result.accepted_cipher_suites]
        assert set(accepted) == _EXPECTED_CIPHER_SUITES

    def test_weak_dh_parameters(self) -> None:
        # Given a server that supports DHE cipher suites with weak DH parameters (512 bits, the default for the OpenSSL 1.0.2
        # s_server), which SSLyze's OpenSSL client rejects in the middle of the handshake
        with LegacyOpenSslServer(openssl_cipher_string=f"{_CIPHER_STRING}:DHE-RSA-AES128-SHA:ADH-AES128-SHA") as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When scanning for cipher suites, it succeeds
            result = Tlsv12ScanImplementation.scan_server(server_info)

        # And all the supported cipher suites were detected, including the DH ones even though SSLyze's OpenSSL client
        #  rejected the handshake for them
        accepted = [accepted.cipher_suite.name for accepted in result.accepted_cipher_suites]
        assert set(accepted) == _EXPECTED_CIPHER_SUITES | {
            "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
            "TLS_DH_anon_WITH_AES_128_CBC_SHA",
        }

        # And the DH handshakes did fail because of the weak parameters, so there is no ephemeral key
        ephemeral_keys = {r.cipher_suite.name: r.ephemeral_key for r in result.accepted_cipher_suites}
        assert ephemeral_keys["TLS_DHE_RSA_WITH_AES_128_CBC_SHA"] is None


def _get_tls_1_2_ciphers(ssl_connection: SslConnection) -> list[str]:
    # OpenSSL 1.1.1+ always includes the TLS 1.3 cipher suites in the list
    return [cipher for cipher in ssl_connection.ssl_client.get_cipher_list() if not cipher.startswith("TLS_")]
