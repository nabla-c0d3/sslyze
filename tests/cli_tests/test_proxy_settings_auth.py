from base64 import b64encode

from sslyze.server_setting import HttpProxySettings


class TestProxyAuthorizationHeader:
    def test_special_char_credentials_not_percent_encoded(self):
        # RFC 7617 basic auth is base64("user:password") with the raw
        # credentials; percent-encoding them first breaks authentication
        # against standard proxies for any credential with special chars.
        settings = HttpProxySettings(
            hostname="proxy.local", port=8080, basic_auth_user="user@corp", basic_auth_password="p@ss:word"
        )
        assert settings.proxy_authorization_header == b64encode(b"user@corp:p@ss:word").decode("utf-8")


class TestProxySettingsFromUrl:
    def test_percent_encoded_credentials_are_decoded(self):
        # The URL carries the encoded form, the proxy wants the raw one:
        # http://user:p%40ss@proxy:3128 must authenticate as "user:p@ss".
        settings = HttpProxySettings.from_url("http://user:p%40ss@proxy.local:3128")
        assert settings.basic_auth_user == "user"
        assert settings.basic_auth_password == "p@ss"
        assert settings.proxy_authorization_header == b64encode(b"user:p@ss").decode("utf-8")

    def test_credentials_without_encoding_are_untouched(self):
        settings = HttpProxySettings.from_url("http://user:secret@proxy.local:3128")
        assert settings.basic_auth_user == "user"
        assert settings.basic_auth_password == "secret"

    def test_no_credentials(self):
        settings = HttpProxySettings.from_url("http://proxy.local:3128")
        assert settings.basic_auth_user is None
        assert settings.basic_auth_password is None
        assert settings.proxy_authorization_header is None
