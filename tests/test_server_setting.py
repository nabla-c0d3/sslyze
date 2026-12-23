from base64 import b64decode

import pytest

from sslyze.server_setting import HttpProxySettings


class TestHttpProxySettings:
    @pytest.mark.parametrize(
        "proxy_url, expected_user, expected_password",
        [
            ("http://user:password@localhost:8080", "user", "password"),
            # Special characters are percent-encoded in the URL
            ("http://user%40domain:p%40ss%3Aw%2Frd%25@localhost:8080", "user@domain", "p@ss:w/rd%"),
            ("http://us%C3%A9r:p%C3%A4ss@localhost:8080", "us\u00e9r", "p\u00e4ss"),
            # Not percent-encoded but still accepted
            ("http://user:p@ss!@localhost:8080", "user", "p@ss!"),
            # The password is allowed to be empty
            ("http://user:@localhost:8080", "user", ""),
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

    def test_no_password_in_url(self):
        # Given a proxy URL with a username but no password
        # When parsing it, it fails
        with pytest.raises(ValueError, match="No password"):
            HttpProxySettings.from_url("http://user@localhost:8080")
