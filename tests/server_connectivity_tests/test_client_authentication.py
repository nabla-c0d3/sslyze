import ssl

from sslyze.json.json_output import _ServerTlsProbingResultAsJson
from sslyze.server_connectivity import (
    ClientAuthRequirementEnum,
    ServerTlsProbingResult,
    check_connectivity_to_server,
)
from sslyze.server_setting import ServerNetworkConfiguration, ServerNetworkLocation
from tests.openssl_server import ClientAuthConfigEnum
from tests.python_tls_server import PythonTlsServer


def _check_connectivity(server: PythonTlsServer) -> ServerTlsProbingResult:
    server_location = ServerNetworkLocation(hostname=server.hostname, port=server.port, ip_address=server.ip_address)
    return check_connectivity_to_server(
        server_location=server_location,
        network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
    )


class TestClientAuthentication:
    def test_optional_client_authentication(self):
        # Given a server that supports optional client authentication
        with PythonTlsServer(client_auth_config=ClientAuthConfigEnum.OPTIONAL) as server:
            # When testing connectivity against it
            tls_probing_result = _check_connectivity(server)

        # It succeeds
        assert tls_probing_result
        assert tls_probing_result.highest_tls_version_supported
        assert tls_probing_result.cipher_suite_supported

        # And it detected the client authentication
        assert tls_probing_result.client_auth_requirement == ClientAuthRequirementEnum.OPTIONAL

        # And the result can be converted to JSON
        server_info_as_json = _ServerTlsProbingResultAsJson.model_validate(tls_probing_result)
        assert server_info_as_json.model_dump_json()

    def test_optional_client_authentication_server_closes_after_handshake(self):
        # Given a TLS 1.3 server that supports optional client authentication and closes connections right after the
        # handshake, without sending a TLS alert
        with PythonTlsServer(
            client_auth_config=ClientAuthConfigEnum.OPTIONAL,
            minimum_tls_version=ssl.TLSVersion.TLSv1_3,
            should_close_after_handshake=True,
        ) as server:
            # When testing connectivity against it
            tls_probing_result = _check_connectivity(server)

        # It succeeds and detected that client authentication is optional
        assert tls_probing_result.client_auth_requirement == ClientAuthRequirementEnum.OPTIONAL

    def test_required_client_authentication_tls_1_2(self):
        # Given a TLS 1.2 server that requires client authentication
        with PythonTlsServer(
            client_auth_config=ClientAuthConfigEnum.REQUIRED,
            maximum_tls_version=ssl.TLSVersion.TLSv1_2,
            minimum_tls_version=ssl.TLSVersion.TLSv1_2,
        ) as server:
            # When testing connectivity against it
            tls_probing_result = _check_connectivity(server)

        # It detected that client authentication is required
        assert tls_probing_result.client_auth_requirement == ClientAuthRequirementEnum.REQUIRED

    def test_required_client_authentication_tls_1_3(self):
        # Given a TLS 1.3 server that requires client authentication
        with PythonTlsServer(
            client_auth_config=ClientAuthConfigEnum.REQUIRED,
            maximum_tls_version=ssl.TLSVersion.TLSv1_3,
            minimum_tls_version=ssl.TLSVersion.TLSv1_3,
        ) as server:
            # When testing connectivity against it
            tls_probing_result = _check_connectivity(server)

        # It detected that client authentication is required
        assert tls_probing_result.client_auth_requirement == ClientAuthRequirementEnum.REQUIRED
