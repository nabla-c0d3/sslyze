import functools
import socket
import ssl

import pytest
from nassl.ephemeral_key_info import OpenSslGroupNameEnum

from sslyze.errors import (
    ConnectionToServerFailed,
    ConnectionToServerTimedOut,
    ServerRejectedConnection,
    ServerTlsConfigurationNotSupported,
)
from sslyze.json.json_output import _ServerTlsProbingResultAsJson
from sslyze.server_connectivity import (
    ClientAuthRequirementEnum,
    TlsVersionEnum,
    _detect_ecdh_support,
    check_connectivity_to_server,
)
from sslyze.server_setting import ServerNetworkConfiguration, ServerNetworkLocation
from tests.markers import can_only_run_on_linux_64
from tests.misbehaving_tls_server import ServerRejectingAllGroups, TlsLibraryEnum
from tests.openssl_server import LegacyOpenSslServer, S_Server_OpenSSL_4_0_0
from tests.python_tls_server import PythonTlsServer


@functools.cache
def is_ipv6_available() -> bool:
    # Short timeout so tests don't hang when IPv6 is broken; cached so the check only runs once
    has_ipv6 = False
    s = socket.socket(socket.AF_INET6)
    s.settimeout(3)
    try:
        s.connect(("2607:f8b0:4005:804::2004", 443))
        has_ipv6 = True
    except Exception:  # noqa
        pass
    finally:
        s.close()
    return has_ipv6


class TestServerConnectivityTester:
    def test_via_direct_connection(self):
        # Given a server location
        server_location = ServerNetworkLocation("www.google.com", 443)

        # When testing connectivity
        tls_probing_result = check_connectivity_to_server(
            server_location=server_location,
            network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
        )

        # It succeeds
        assert tls_probing_result.cipher_suite_supported
        assert tls_probing_result.highest_tls_version_supported
        assert tls_probing_result.client_auth_requirement
        assert tls_probing_result.supports_ecdh_key_exchange

        # And the result can be converted to JSON
        tls_probing_result_as_json = _ServerTlsProbingResultAsJson.model_validate(tls_probing_result)
        assert tls_probing_result_as_json.model_dump_json()

    def test_via_direct_connection_but_server_timed_out(self):
        # Given a server location for a server that's offline
        server_location = ServerNetworkLocation(
            hostname="notarealdomain.not.real.notreal.not", port=1234, ip_address="123.123.123.123"
        )

        # When testing connectivity, it fails with the right error
        with pytest.raises(ConnectionToServerTimedOut):
            check_connectivity_to_server(
                server_location=server_location,
                network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
            )

    def test_via_direct_connection_but_server_rejected_connection(self):
        # Given a server location for a server that's offline
        server_location = ServerNetworkLocation(hostname="localhost", port=1234)

        # When testing connectivity, it fails with the right error
        with pytest.raises(ServerRejectedConnection):
            check_connectivity_to_server(
                server_location=server_location,
                network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
            )

    @pytest.mark.skip("badssl.com has become too flaky; TODO(AD): Replace with an offline test")
    def test_via_direct_connection_but_server_tls_config_not_supported(self):
        # Given a server location for a server that only supports DH settings that SSLyze can't use
        server_location = ServerNetworkLocation(hostname="dh480.badssl.com", port=443)

        # When testing connectivity, it fails with the right error
        with pytest.raises(ServerTlsConfigurationNotSupported):
            check_connectivity_to_server(
                server_location=server_location,
                network_configuration=ServerNetworkConfiguration(
                    # The baddsl.com servers are flaky, so we need more retries
                    tls_server_name_indication=server_location.hostname,
                    network_max_retries=10,
                ),
            )

    def test_tls_1_only(self):
        # Given a server that only supports TLS 1.0
        with PythonTlsServer(
            minimum_tls_version=ssl.TLSVersion.TLSv1, maximum_tls_version=ssl.TLSVersion.TLSv1
        ) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, port=server.port, ip_address=server.ip_address
            )

            # When testing connectivity against it
            tls_probing_result = check_connectivity_to_server(
                server_location=server_location,
                network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
            )

        # It succeeds
        assert tls_probing_result
        assert tls_probing_result.client_auth_requirement
        assert tls_probing_result.cipher_suite_supported

        # And it detected that only TLS 1.0 is supported
        assert tls_probing_result.highest_tls_version_supported == TlsVersionEnum.TLS_1_0

    def test_tls_1_3_only(self):
        # Given a server that only supports TLS 1.3
        server_location = ServerNetworkLocation(hostname="tls13.1d.pw", port=443)

        # When testing connectivity against it
        tls_probing_result = check_connectivity_to_server(
            server_location=server_location,
            network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
        )

        # It succeeds
        assert tls_probing_result
        assert tls_probing_result.client_auth_requirement
        assert tls_probing_result.cipher_suite_supported

        # And it detected that only TLS 1.3 is supported
        assert tls_probing_result.highest_tls_version_supported == TlsVersionEnum.TLS_1_3

    def test_ipv6(self):
        if not is_ipv6_available():
            pytest.skip("IPv6 not available")

        # Given a server accessible via IPv6
        server_location = ServerNetworkLocation(
            hostname="www.google.com", port=443, ip_address="2607:f8b0:4005:804::2004"
        )

        # When testing connectivity against it
        tls_probing_result = check_connectivity_to_server(
            server_location=server_location,
            network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
        )

        # It succeeds
        assert tls_probing_result
        assert tls_probing_result.client_auth_requirement
        assert tls_probing_result.highest_tls_version_supported
        assert tls_probing_result.cipher_suite_supported

    def test_international_hostname(self):
        # Given a server with non-ascii characters in its hostname
        server_location = ServerNetworkLocation(hostname="www.société.com", port=443)

        # When testing connectivity against it
        tls_probing_result = check_connectivity_to_server(
            server_location=server_location,
            network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
        )

        # It succeeds
        assert tls_probing_result
        assert tls_probing_result.client_auth_requirement
        assert tls_probing_result.highest_tls_version_supported
        assert tls_probing_result.cipher_suite_supported

        # And the result can be converted to JSON
        tls_probing_result_as_json = _ServerTlsProbingResultAsJson.model_validate(tls_probing_result)
        assert tls_probing_result_as_json.model_dump_json()

    @can_only_run_on_linux_64
    def test_server_triggers_unexpected_connection_error(self):
        # Test for https://github.com/nabla-c0d3/sslyze/issues/430
        # Given a server that will trigger an unexpected / non-normal error during connectivity testing
        with LegacyOpenSslServer(
            # We test this behavior using the following error: the server requires the right SNI to be sent...
            require_server_name_indication_value="server.com"
        ) as server:
            server_location = ServerNetworkLocation(
                # ... but SSLyze will send a different value for SNI
                hostname="not_the_right_value.com",
                ip_address=server.ip_address,
                port=server.port,
            )

            # When testing connectivity against it
            # It fails and the actual error / root cause is mentioned in the message
            with pytest.raises(ConnectionToServerFailed, match="unrecognized name"):
                check_connectivity_to_server(
                    server_location=server_location,
                    network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
                )

    @can_only_run_on_linux_64
    def test_server_only_supports_sslv2(self):
        # Given a TLS server that only supports SSLv2
        with LegacyOpenSslServer(openssl_cipher_string="SSLv2") as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )

            # When testing connectivity against it
            # It fails and the fact that the server only supports SSL 2.0 is mentioned in the error
            with pytest.raises(ConnectionToServerFailed, match="SSL 2.0"):
                check_connectivity_to_server(
                    server_location=server_location,
                    network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
                )

    @can_only_run_on_linux_64
    @pytest.mark.parametrize(
        "pq_group",
        [
            # Hybrid group, key share sent by SSLyze upfront
            OpenSslGroupNameEnum.X25519MLKEM768,
            # The next 3 cases are for https://github.com/nabla-c0d3/sslyze/issues/755
            # Hybrid group, key share sent upfront because tls13.1d.pw intermittently fails the handshake without it
            OpenSslGroupNameEnum.SecP256r1MLKEM768,
            # Hybrid group, no key share sent upfront: the server has to send a HelloRetryRequest
            OpenSslGroupNameEnum.SecP384r1MLKEM1024,
            # Pure post-quantum group, no key share sent upfront: the server has to send a HelloRetryRequest
            OpenSslGroupNameEnum.MLKEM768,
        ],
    )
    def test_server_only_supports_post_quantum_group(self, pq_group: OpenSslGroupNameEnum) -> None:
        # Given a TLS 1.3 server that only accepts a specific post-quantum/hybrid group
        with S_Server_OpenSSL_4_0_0(groups=pq_group.value, should_only_support_tls_1_3=True) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )

            # When testing connectivity against it
            tls_probing_result = check_connectivity_to_server(
                server_location=server_location,
                network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
            )

        # It succeeds and detects TLS 1.3 support
        assert tls_probing_result.highest_tls_version_supported == TlsVersionEnum.TLS_1_3
        assert tls_probing_result.cipher_suite_supported
        assert tls_probing_result.client_auth_requirement == ClientAuthRequirementEnum.DISABLED

        # And the result can be converted to JSON
        tls_probing_result_as_json = _ServerTlsProbingResultAsJson.model_validate(tls_probing_result)
        assert tls_probing_result_as_json.model_dump_json()

    @pytest.mark.parametrize("tls_library_to_mimic", TlsLibraryEnum)
    def test_ecdh_support_is_not_detected(self, tls_library_to_mimic: TlsLibraryEnum) -> None:
        # Given a TLS 1.3 server that does not send a handshake_failure alert when it supports none of the client's groups
        with ServerRejectingAllGroups(tls_library_to_mimic) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )

            # When checking for ECDH support during connectivity testing, it succeeds
            is_ecdh_supported = _detect_ecdh_support(
                server_location=server_location,
                network_config=ServerNetworkConfiguration.default_for_server_location(server_location),
                tls_version=TlsVersionEnum.TLS_1_3,
            )

        # And ECDH was detected as not supported
        assert not is_ecdh_supported
