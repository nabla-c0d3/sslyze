from dataclasses import dataclass
from email.message import Message
from http.client import HTTPResponse

import pytest
from nassl.base_ssl_client import ClientCertificateRequested

from sslyze.plugins.http_headers_plugin import (
    HttpHeadersImplementation,
    HttpHeadersScanResult,
    HttpHeadersScanResultAsJson,
    _detect_http_redirection,
    _parse_hsts_header_from_http_response,
)
from sslyze.server_setting import (
    ClientAuthenticationCredentials,
    ServerNetworkConfiguration,
    ServerNetworkLocation,
)
from tests.connectivity_utils import check_connectivity_to_server_and_return_info
from tests.markers import can_only_run_on_linux_64
from tests.openssl_server import ClientAuthConfigEnum, LegacyOpenSslServer, ModernOpenSslServer
from tests.python_tls_server import PythonTlsServer


class TestHttpHeadersPlugin:
    def test_hsts_enabled(self) -> None:
        # Given a server to scan that has HSTS enabled
        server_location = ServerNetworkLocation("cloudflare.com", 443)
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # When scanning for HTTP headers, it succeeds
        result: HttpHeadersScanResult = HttpHeadersImplementation.scan_server(server_info)

        # And only HSTS is detected
        assert result.http_request_sent
        assert result.http_path_redirected_to
        assert result.strict_transport_security_header

        # And a CLI output can be generated
        assert HttpHeadersImplementation.cli_connector_cls.result_to_console_output(result)

        # And the result can be converted to JSON
        result_as_json = HttpHeadersScanResultAsJson.model_validate(result).model_dump_json()
        assert result_as_json

    def test_hsts_disabled(self) -> None:
        # Given a server to scan that does not have security headers
        with PythonTlsServer() as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, port=server.port, ip_address=server.ip_address
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When scanning for HTTP headers, it succeeds
            result: HttpHeadersScanResult = HttpHeadersImplementation.scan_server(server_info)

        # And no headers are detected
        assert result.http_request_sent
        assert not result.strict_transport_security_header

        # And a CLI output can be generated
        assert HttpHeadersImplementation.cli_connector_cls.result_to_console_output(result)

        # And the result can be converted to JSON
        result_as_json = HttpHeadersScanResultAsJson.model_validate(result).model_dump_json()
        assert result_as_json

    def test_non_ascii_server_name_indication(self) -> None:
        # Given a server to scan
        with PythonTlsServer() as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, port=server.port, ip_address=server.ip_address
            )
            # And SSLyze is configured to send an SNI containing non-ASCII characters
            network_config = ServerNetworkConfiguration(tls_server_name_indication="测试.example")
            server_info = check_connectivity_to_server_and_return_info(server_location, network_config)

            # When scanning for HTTP headers, it succeeds
            result: HttpHeadersScanResult = HttpHeadersImplementation.scan_server(server_info)

        # And the right Host header was sent, including the port as it is not the default port
        assert f"\r\nHost: xn--0zwm56d.example:{server.port}\r\n" in result.http_request_sent

    @can_only_run_on_linux_64
    def test_http_error(self) -> None:
        # Given a server to scan
        with ModernOpenSslServer(
            # And the server will trigger an error when receiving an HTTP request
            should_reply_to_http_requests=False
        ) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When scanning for HTTP headers, it succeeds
            result: HttpHeadersScanResult = HttpHeadersImplementation.scan_server(server_info)

        # And the result mention the error returned by the server when sending an HTTP request
        assert result.http_error_trace
        assert result.http_request_sent

        # And the other result fields are not set
        assert not result.http_path_redirected_to

        # And a CLI output can be generated
        assert HttpHeadersImplementation.cli_connector_cls.result_to_console_output(result)

        # And the result can be converted to JSON
        result_as_json = HttpHeadersScanResultAsJson.model_validate(result).model_dump_json()
        assert result_as_json

    @can_only_run_on_linux_64
    def test_fails_when_client_auth_failed(self) -> None:
        # Given a server that requires client authentication
        with LegacyOpenSslServer(client_auth_config=ClientAuthConfigEnum.REQUIRED) as server:
            # And sslyze does NOT provide a client certificate
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When scanning for HTTP headers, it fails
            with pytest.raises(ClientCertificateRequested):
                HttpHeadersImplementation.scan_server(server_info)

    @can_only_run_on_linux_64
    def test_works_when_client_auth_succeeded(self) -> None:
        # Given a server that requires client authentication
        with LegacyOpenSslServer(client_auth_config=ClientAuthConfigEnum.REQUIRED) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            # And sslyze provides a client certificate
            network_config = ServerNetworkConfiguration(
                tls_server_name_indication=server.hostname,
                tls_client_auth_credentials=ClientAuthenticationCredentials(
                    certificate_chain_path=server.get_client_certificate_path(), key_path=server.get_client_key_path()
                ),
            )
            server_info = check_connectivity_to_server_and_return_info(server_location, network_config)

            # When scanning for HTTP headers, it succeeds
            result: HttpHeadersScanResult = HttpHeadersImplementation.scan_server(server_info)

            assert not result.strict_transport_security_header


@dataclass
class _MockHttpResponse(HTTPResponse):
    status: int
    _headers: dict[str, str]
    fp: None = None  # type: ignore

    @property
    def headers(self) -> Message:  # type: ignore
        message = Message()
        for name, value in self._headers.items():
            message[name] = value
        return message


class TestHttpRedirection:
    def test_no_redirection(self) -> None:
        # Given an HTTP response with no redirection
        http_response = _MockHttpResponse(
            status=200,
            _headers={},
        )

        # When it gets parsed
        next_location_path = _detect_http_redirection(
            http_response=http_response, server_host_name="lol.com", server_port=443
        )

        # No new location is returned
        assert next_location_path is None

    @pytest.mark.parametrize(
        "location, expected_path",
        [
            ("/newpath", "/newpath"),
            ("https://lol.com/newpath", "/newpath"),
            # Resolved against the current path
            ("page", "/dir/page"),
            # Case-insensitive hostname, fragment dropped
            ("https://LOL.com/page#section", "/page"),
            # Characters not allowed in a request get percent-encoded
            ("/some page", "/some%20page"),
        ],
    )
    def test_redirection_same_server(self, location: str, expected_path: str) -> None:
        # Given an HTTP response with a redirection to the same server
        http_response = _MockHttpResponse(status=302, _headers={"Location": location})

        # When it gets parsed
        next_location_path = _detect_http_redirection(
            http_response=http_response, server_host_name="Lol.com", server_port=443, current_path="/dir/index?a=1"
        )

        # The new location is returned
        assert next_location_path == expected_path

    def test_redirection_same_server_ipv6(self) -> None:
        # Given an HTTP response from an IPv6 server with a redirection to the same server
        http_response = _MockHttpResponse(status=302, _headers={"Location": "/newpath"})

        # When it gets parsed
        next_location_path = _detect_http_redirection(
            http_response=http_response, server_host_name="2001:db8::1", server_port=443
        )

        # The new location is returned
        assert next_location_path == "/newpath"

    @pytest.mark.parametrize(
        "location",
        [
            # Different hostname
            "https://otherdomain.com/newpath",
            # Different port
            "https://lol.com:444/newpath",
            # Not an HTTPS URL
            "http://lol.com/",
            # Invalid URL
            "https://lol.com:port/",
        ],
    )
    def test_redirection_cannot_be_followed(self, location: str) -> None:
        # Given an HTTP response with a redirection to another server, or to an invalid URL
        http_response = _MockHttpResponse(status=302, _headers={"Location": location})

        # When it gets parsed, it does not crash
        next_location_path = _detect_http_redirection(
            http_response=http_response, server_host_name="lol.com", server_port=443
        )

        # And no new location is returned
        assert next_location_path is None


class TestHstsHeaderParsing:
    def test_lowercase_directives(self) -> None:
        # Given an HTTP response with an HSTS header that spells every directive in lowercase
        http_response = _MockHttpResponse(
            status=200,
            _headers={"strict-transport-security": "max-age=31536000; includesubdomains; preload"},
        )

        # When it gets parsed
        hsts_header = _parse_hsts_header_from_http_response(http_response)

        # Every directive is detected
        assert hsts_header
        assert hsts_header.max_age == 31536000
        assert hsts_header.include_subdomains
        assert hsts_header.preload

    def test_uppercase_directives(self) -> None:
        # Given an HTTP response with an HSTS header that spells every directive in uppercase
        http_response = _MockHttpResponse(
            status=200,
            _headers={"strict-transport-security": "MAX-AGE=31536000; INCLUDESUBDOMAINS; PRELOAD"},
        )

        # When it gets parsed
        hsts_header = _parse_hsts_header_from_http_response(http_response)

        # Every directive is still detected, as directive names are case-insensitive
        assert hsts_header
        assert hsts_header.max_age == 31536000
        assert hsts_header.include_subdomains
        assert hsts_header.preload

    def test_whitespace_around_equal_sign(self) -> None:
        # Given an HTTP response with an HSTS header that has whitespace around the max-age equal sign
        http_response = _MockHttpResponse(
            status=200,
            _headers={"strict-transport-security": "max-age = 31536000"},
        )

        # When it gets parsed, it succeeds
        hsts_header = _parse_hsts_header_from_http_response(http_response)

        # And the max age is detected
        assert hsts_header
        assert hsts_header.max_age == 31536000

    def test_quoted_max_age(self) -> None:
        # Given an HTTP response with an HSTS header whose max-age value is quoted
        http_response = _MockHttpResponse(
            status=200,
            _headers={"strict-transport-security": 'max-age="31536000"'},
        )

        # When it gets parsed, it succeeds
        hsts_header = _parse_hsts_header_from_http_response(http_response)

        # And the max age is detected
        assert hsts_header
        assert hsts_header.max_age == 31536000

    def test_max_age_value_is_not_a_number(self) -> None:
        # Given an HTTP response with an HSTS header whose max-age value is not a number
        http_response = _MockHttpResponse(
            status=200,
            _headers={"strict-transport-security": "max-age=forever; includeSubDomains"},
        )

        # When it gets parsed, it does not crash
        hsts_header = _parse_hsts_header_from_http_response(http_response)

        # And the max age is left unset while the other directives are still detected
        assert hsts_header
        assert hsts_header.max_age is None
        assert hsts_header.include_subdomains

    def test_unrecognized_directive(self) -> None:
        # Given an HTTP response with an HSTS header that contains a directive sslyze does not know about
        http_response = _MockHttpResponse(
            status=200,
            _headers={"strict-transport-security": "max-age=31536000; includeSubDomain"},
        )

        # When it gets parsed, it does not crash
        hsts_header = _parse_hsts_header_from_http_response(http_response)

        # And the recognized directives are still detected
        assert hsts_header
        assert hsts_header.max_age == 31536000
        assert not hsts_header.include_subdomains
