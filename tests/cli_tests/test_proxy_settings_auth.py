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
