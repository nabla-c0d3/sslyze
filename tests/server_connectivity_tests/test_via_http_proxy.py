import socket
import threading

import pytest

from sslyze.errors import (
    ConnectionToHttpProxyFailed,
    ConnectionToHttpProxyTimedOut,
    HttpProxyRejectedConnection,
)
from sslyze.json.json_output import _ServerTlsProbingResultAsJson
from sslyze.server_connectivity import check_connectivity_to_server
from sslyze.server_setting import HttpProxySettings, ServerNetworkConfiguration, ServerNetworkLocation
from tests.server_connectivity_tests.tiny_proxy import ProxyHandler, ThreadingHTTPServer


class TestServerConnectivityTesterWithProxy:
    def test_via_http_proxy(self):
        # Given an HTTP proxy
        proxy_port = 8123
        proxy_server = ThreadingHTTPServer(("", proxy_port), ProxyHandler)
        proxy_server_thread = threading.Thread(target=proxy_server.serve_forever)
        proxy_server_thread.start()

        # And a server location
        server_location = ServerNetworkLocation(
            hostname="www.google.com",
            port=443,
            # Configured with this proxy
            http_proxy_settings=HttpProxySettings("localhost", proxy_port),
        )

        # When testing connectivity
        try:
            tls_probing_result = check_connectivity_to_server(
                server_location=server_location,
                network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
            )
        finally:
            proxy_server.shutdown()

        # It succeeds
        assert tls_probing_result.cipher_suite_supported
        assert tls_probing_result.highest_tls_version_supported
        assert tls_probing_result.client_auth_requirement

        # And the result can be converted to JSON
        tls_probing_result_as_json = _ServerTlsProbingResultAsJson.model_validate(tls_probing_result)
        assert tls_probing_result_as_json.model_dump_json()

    @pytest.mark.parametrize(
        "hostname, credentials, expected_target, expected_headers",
        [
            pytest.param("2001:db8::1", (None, None), "[2001:db8::1]:443", [], id="ipv6 address"),
            pytest.param(
                "www.example.com",
                ("user", "pass"),
                "www.example.com:443",
                ["Proxy-Authorization: Basic dXNlcjpwYXNz"],
                id="basic auth",
            ),
        ],
    )
    def test_via_http_proxy_connect_request(self, hostname, credentials, expected_target, expected_headers):
        # Given an HTTP proxy that records the request it receives, and then rejects it
        received_requests = []

        def _run_proxy(listening_sock: socket.socket) -> None:
            sock, _ = listening_sock.accept()
            with sock:
                request = b""
                while not request.endswith(b"\r\n\r\n"):
                    data = sock.recv(4096)
                    if not data:
                        break
                    request += data
                received_requests.append(request.decode())
                sock.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")

        with socket.create_server(("localhost", 0)) as listening_sock:
            proxy_thread = threading.Thread(target=_run_proxy, args=(listening_sock,), daemon=True)
            proxy_thread.start()

            # And a server location configured with this proxy
            server_location = ServerNetworkLocation(
                hostname=hostname,
                port=443,
                http_proxy_settings=HttpProxySettings("localhost", listening_sock.getsockname()[1], *credentials),
            )

            # When testing connectivity, the connection gets recorded (and then rejected) by the proxy
            with pytest.raises(HttpProxyRejectedConnection):
                check_connectivity_to_server(
                    server_location=server_location,
                    network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
                )
            proxy_thread.join(timeout=5)

        # And the proxy received a valid CONNECT request
        assert received_requests[0].split("\r\n") == [
            f"CONNECT {expected_target} HTTP/1.1",
            f"Host: {expected_target}",
            *expected_headers,
            "",
            "",
        ]

    def test_via_http_proxy_but_proxy_dns_error(self):
        # Given a server location
        server_location = ServerNetworkLocation(
            hostname="www.google.com",
            port=443,
            # Configured with a proxy that cannot be looked up via DNS
            http_proxy_settings=HttpProxySettings("notarealdomain.not.real.notreal.not", 443),
        )

        # When testing connectivity, it fails with the right error
        with pytest.raises(ConnectionToHttpProxyFailed):
            check_connectivity_to_server(
                server_location=server_location,
                network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
            )

    def test_via_http_proxy_but_proxy_timed_out(self):
        # Given a server location
        server_location = ServerNetworkLocation(
            hostname="www.google.com",
            port=443,
            # Configured with a proxy that will time out
            http_proxy_settings=HttpProxySettings("1.2.3.4", 80),
        )

        # When testing connectivity, it fails with the right error
        with pytest.raises(ConnectionToHttpProxyTimedOut):
            check_connectivity_to_server(
                server_location=server_location,
                network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
            )

    @pytest.mark.parametrize("proxy_response", [b"HTTP/1.1 not-a-status-code\r\n\r\n", b"This is not HTTP/1.1\r\n\r\n"])
    def test_via_http_proxy_but_proxy_response_is_not_valid(self, proxy_response):
        # Given an HTTP proxy that returns an invalid response to the CONNECT request
        with socket.create_server(("127.0.0.1", 0)) as proxy_socket:

            def send_invalid_response():
                client_socket, _ = proxy_socket.accept()
                with client_socket:
                    client_socket.recv(4096)
                    client_socket.sendall(proxy_response)

            threading.Thread(target=send_invalid_response, daemon=True).start()

            # And a server location configured with this proxy
            server_location = ServerNetworkLocation(
                hostname="www.google.com",
                port=443,
                http_proxy_settings=HttpProxySettings("127.0.0.1", proxy_socket.getsockname()[1]),
            )

            # When testing connectivity, it fails with the right error
            with pytest.raises(HttpProxyRejectedConnection, match="valid HTTP response"):
                check_connectivity_to_server(
                    server_location=server_location,
                    network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
                )

    def test_via_http_proxy_but_proxy_rejected_connection(self):
        # Given a server location
        server_location = ServerNetworkLocation(
            hostname="www.google.com",
            port=443,
            # Configured with a proxy that's offline
            http_proxy_settings=HttpProxySettings("localhost", 1234),
        )

        # When testing connectivity, it fails with the right error
        with pytest.raises(HttpProxyRejectedConnection):
            check_connectivity_to_server(
                server_location=server_location,
                network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
            )

    def test_via_http_proxy_but_proxy_rejected_http_connect(self):
        # Given a server location
        server_location = ServerNetworkLocation(
            hostname="www.google.com",
            port=443,
            # Configured with a proxy that is going to reject the HTTP CONNECT request
            http_proxy_settings=HttpProxySettings("www.hotmail.com", 443),
        )

        # When testing connectivity, it fails with the right error
        with pytest.raises(HttpProxyRejectedConnection):
            check_connectivity_to_server(
                server_location=server_location,
                network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
            )

    def test_via_http_proxy_but_proxy_closed_connection(self):
        # Given an HTTP proxy that closes the connection without replying to the CONNECT request
        with socket.create_server(("127.0.0.1", 0)) as proxy_socket:

            def close_connection_after_connect_request():
                client_socket, _ = proxy_socket.accept()
                # Read the CONNECT request so that close() sends a FIN instead of a RST
                client_socket.recv(4096)
                client_socket.close()

            threading.Thread(target=close_connection_after_connect_request, daemon=True).start()

            # And a server location configured with this proxy
            server_location = ServerNetworkLocation(
                hostname="www.google.com",
                port=443,
                http_proxy_settings=HttpProxySettings("127.0.0.1", proxy_socket.getsockname()[1]),
            )

            # When testing connectivity; in a daemon thread so that the test fails instead of hanging forever
            connectivity_errors = []

            def check_connectivity():
                try:
                    check_connectivity_to_server(
                        server_location=server_location,
                        network_configuration=ServerNetworkConfiguration.default_for_server_location(server_location),
                    )
                except ConnectionToHttpProxyFailed as e:
                    connectivity_errors.append(e)

            connectivity_thread = threading.Thread(target=check_connectivity, daemon=True)
            connectivity_thread.start()
            connectivity_thread.join(timeout=10)

        # It fails with the right error
        assert not connectivity_thread.is_alive(), "Connectivity testing did not return"
        assert len(connectivity_errors) == 1
        assert isinstance(connectivity_errors[0], HttpProxyRejectedConnection)
