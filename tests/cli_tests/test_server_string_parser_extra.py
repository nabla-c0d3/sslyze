import pytest

from sslyze.cli.server_string_parser import CommandLineServerStringParser, InvalidServerStringError


class TestParseServerStringExtra:
    def test_ipv6_ip_hint_keeps_port(self):
        # A port given in an IPv6 {ip} hint was parsed and then overwritten
        # by the IPv4 fallback parsing of the hostname part.
        host, ip, port = CommandLineServerStringParser.parse_server_string("example.com{[2001:db8::1]:8080}")
        assert host == "example.com"
        assert ip == "2001:db8::1"
        assert port == 8080

    def test_ipv4_rejects_trailing_garbage(self):
        # "host:443:garbage" was silently accepted as host:443
        with pytest.raises(InvalidServerStringError):
            CommandLineServerStringParser.parse_server_string("example.com:443:garbage")

    def test_bare_ipv6_rejected(self):
        # "::1" was misparsed as host="" port=1
        with pytest.raises(InvalidServerStringError):
            CommandLineServerStringParser.parse_server_string("::1")

    def test_ipv4_still_ok(self):
        host, ip, port = CommandLineServerStringParser.parse_server_string("example.com:8443")
        assert (host, ip, port) == ("example.com", None, 8443)

    def test_ipv6_still_ok(self):
        host, ip, port = CommandLineServerStringParser.parse_server_string("[2001:db8::1]:443")
        assert (host, ip, port) == ("2001:db8::1", None, 443)
