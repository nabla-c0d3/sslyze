import pytest

from sslyze.cli.server_string_parser import CommandLineServerStringParser, InvalidServerStringError


class TestCommandLineServerStringParser:
    def test(self):
        server_string = "www.google.com"
        hostname, ip_address, port = CommandLineServerStringParser.parse_server_string(server_string)
        assert "www.google.com" == hostname
        assert not port
        assert not ip_address

    def test_with_port(self):
        server_string = "www.google.com:443"
        hostname, ip_address, port = CommandLineServerStringParser.parse_server_string(server_string)
        assert "www.google.com" == hostname
        assert 443 == port
        assert not ip_address

    def test_ipv4_as_hint(self):
        server_string = "www.google.com{192.168.2.1}"
        hostname, ip_address, port = CommandLineServerStringParser.parse_server_string(server_string)
        assert "www.google.com" == hostname
        assert not port
        assert "192.168.2.1" == ip_address

    def test_ipv4_as_hint_with_port(self):
        server_string = "www.google.com:443{192.168.2.1}"
        hostname, ip_address, port = CommandLineServerStringParser.parse_server_string(server_string)
        assert "www.google.com" == hostname
        assert 443 == port
        assert "192.168.2.1" == ip_address

    def test_ipv6(self):
        server_string = "[2604:5500:c370:e100:15ba:f57b:e10e:50c1]"
        hostname, ip_address, port = CommandLineServerStringParser.parse_server_string(server_string)
        assert "2604:5500:c370:e100:15ba:f57b:e10e:50c1" == hostname
        assert not port
        assert not ip_address

    def test_ipv6_with_port(self):
        server_string = "[2604:5500:c370:e100:15ba:f57b:e10e:50c1]:443"
        hostname, ip_address, port = CommandLineServerStringParser.parse_server_string(server_string)
        assert "2604:5500:c370:e100:15ba:f57b:e10e:50c1" == hostname
        assert 443 == port
        assert not ip_address

    def test_ipv6_as_hint(self):
        server_string = "www.google.com{[2604:5500:c370:e100:15ba:f57b:e10e:50c1]}"
        hostname, ip_address, port = CommandLineServerStringParser.parse_server_string(server_string)
        assert "www.google.com" == hostname
        assert not port
        assert "2604:5500:c370:e100:15ba:f57b:e10e:50c1" == ip_address

    def test_ipv6_as_hint_with_port(self):
        server_string = "www.google.com:443{[2604:5500:c370:e100:15ba:f57b:e10e:50c1]}"
        hostname, ip_address, port = CommandLineServerStringParser.parse_server_string(server_string)
        assert "www.google.com" == hostname
        assert 443 == port
        assert "2604:5500:c370:e100:15ba:f57b:e10e:50c1" == ip_address

    @pytest.mark.parametrize(
        "server_string",
        [
            pytest.param("www.google.com:abc", id="port not an int"),
            pytest.param("[::1", id="missing closing bracket"),
            pytest.param("user@www.google.com", id="credentials"),
            pytest.param("{127.0.0.1}", id="no hostname"),
            pytest.param("www.google.com{999.1.1.1}", id="invalid IP address"),
            pytest.param("www.google.com{127.0.0.1", id="missing closing brace"),
        ],
    )
    def test_invalid(self, server_string):
        with pytest.raises(InvalidServerStringError):
            CommandLineServerStringParser.parse_server_string(server_string)
