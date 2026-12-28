from base64 import b64decode

import pytest

from sslyze import (
    InvalidServerHostnameError,
    ProtocolWithOpportunisticTlsEnum,
    ServerNetworkConfiguration,
    ServerNetworkLocation,
)
from sslyze.errors import InvalidServerNetworkConfigurationError
from sslyze.server_setting import HttpProxySettings, _get_authority


class TestServerNetworkLocation:
    @pytest.mark.parametrize(
        "invalid_hostname",
        [
            pytest.param("www..com", id="empty label"),
            pytest.param(f"{'a' * 64}.com", id="label too long"),
            pytest.param("", id="no hostname"),
        ],
    )
    def test_invalid_hostname(self, invalid_hostname):
        # Given an invalid hostname
        # When creating a server location for it, it fails with a dedicated error
        with pytest.raises(InvalidServerHostnameError):
            ServerNetworkLocation(hostname=invalid_hostname, ip_address="127.0.0.1")


class TestServerNetworkConfiguration:
    @pytest.mark.parametrize("invalid_server_name_indication", ["www..com", ".", "www.example.com.."])
    def test_invalid_server_name_indication(self, invalid_server_name_indication: str):
        with pytest.raises(InvalidServerNetworkConfigurationError):
            ServerNetworkConfiguration(tls_server_name_indication=invalid_server_name_indication)

    @pytest.mark.parametrize(
        "server_name_indication, expected_server_name_indication",
        [
            pytest.param("测试.example", "xn--0zwm56d.example", id="no trailing dot"),
            pytest.param("测试.example.", "xn--0zwm56d.example.", id="trailing dot"),
            pytest.param("测试.example。", "xn--0zwm56d.example.", id="trailing ideographic full stop"),
        ],
    )
    def test_non_ascii_server_name_indication(self, server_name_indication: str, expected_server_name_indication: str):
        network_config = ServerNetworkConfiguration(tls_server_name_indication=server_name_indication)
        assert network_config.tls_server_name_indication == expected_server_name_indication

    def test_xmpp_to_hostname_defaults_to_unicode_hostname(self):
        # Given a non-ASCII hostname
        # When creating a configuration for XMPP without specifying the XMPP hostname
        network_config = ServerNetworkConfiguration(
            tls_server_name_indication="测试.example",
            tls_opportunistic_encryption=ProtocolWithOpportunisticTlsEnum.XMPP,
        )

        # Then only the SNI gets converted, as XMPP uses the unicode hostname
        assert network_config.tls_server_name_indication == "xn--0zwm56d.example"
        assert network_config.xmpp_to_hostname == "测试.example"


@pytest.mark.parametrize(
    "hostname, expected_authority",
    [
        pytest.param("192.0.2.1", "192.0.2.1:443", id="ipv4 address"),
        pytest.param("2001:db8::1", "[2001:db8::1]:443", id="ipv6 address"),
        pytest.param("fe80::1%eth0", "[fe80::1%25eth0]:443", id="ipv6 address with zone id"),
    ],
)
def test_get_authority(hostname, expected_authority):
    assert _get_authority(hostname, 443) == expected_authority


class TestHttpProxySettings:
    @pytest.mark.parametrize(
        "proxy_url, expected_user, expected_password",
        [
            pytest.param(
                "http://user%40domain:p%40ss%3Aw%2Frd%25@localhost:8080",
                "user@domain",
                "p@ss:w/rd%",
                id="percent-encoded special characters",
            ),
            pytest.param("http://user:p@ss!@localhost:8080", "user", "p@ss!", id="special characters not encoded"),
            pytest.param("http://user:@localhost:8080", "user", "", id="empty password"),
        ],
    )
    def test_credentials_in_url(self, proxy_url: str, expected_user: str, expected_password: str):
        # Given a proxy URL with credentials
        # When parsing it
        proxy_settings = HttpProxySettings.from_url(proxy_url)

        # The right settings are returned
        assert proxy_settings == HttpProxySettings("localhost", 8080, expected_user, expected_password)

        # And the credentials to send to the proxy are the actual credentials
        assert proxy_settings.proxy_authorization_header
        credentials = b64decode(proxy_settings.proxy_authorization_header).decode()
        assert credentials == f"{expected_user}:{expected_password}"

    def test_no_credentials_in_url(self):
        # Given a proxy URL without credentials
        # When parsing it
        proxy_settings = HttpProxySettings.from_url("http://localhost:8080")

        # The right settings are returned
        assert proxy_settings == HttpProxySettings("localhost", 8080)

        # And there are no credentials to send to the proxy
        assert proxy_settings.proxy_authorization_header is None

    @pytest.mark.parametrize(
        "proxy_url, expected_error",
        [
            pytest.param("http://user@localhost:8080", "No password", id="no password"),
            pytest.param("http://:password@localhost:8080", "No username", id="empty username"),
            pytest.param("http://us%3Aer:password@localhost:8080", "cannot contain a colon", id="colon in username"),
        ],
    )
    def test_invalid_credentials_in_url(self, proxy_url: str, expected_error: str):
        # Given a proxy URL with invalid credentials
        # When parsing it, it fails
        with pytest.raises(ValueError, match=expected_error):
            HttpProxySettings.from_url(proxy_url)
