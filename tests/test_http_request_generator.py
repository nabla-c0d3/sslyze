import pytest

from sslyze.connection_helpers.http_request_generator import HttpRequestGenerator


class TestHttpRequestGenerator:
    @pytest.mark.parametrize(
        "host, port, expected_host_header",
        [
            pytest.param("www.example.com", 443, "www.example.com", id="default port"),
            pytest.param("2001:db8::1", 8443, "[2001:db8::1]:8443", id="ipv6 address and other port"),
        ],
    )
    def test_host_header(self, host: str, port: int, expected_host_header: str) -> None:
        request = HttpRequestGenerator.get_request(host=host, port=port)
        assert f"\r\nHost: {expected_host_header}\r\n" in request.decode("ascii")
