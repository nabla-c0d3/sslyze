from ipaddress import ip_address

import pytest
from cryptography.x509 import DNSName, IPAddress

from sslyze.plugins.certificate_info.implementation import _get_subject_for_validation


class TestGetSubjectForValidation:
    @pytest.mark.parametrize(
        ("server_name_indication", "expected_subject"),
        [
            ("www.example.com", DNSName("www.example.com")),
            # Fully-qualified domain name with a trailing dot
            ("www.example.com.", DNSName("www.example.com")),
            # Non-ASCII hostnames, including with a trailing dot and with a trailing ideographic full stop
            ("测试.example", DNSName("xn--0zwm56d.example")),
            ("测试.example.", DNSName("xn--0zwm56d.example")),
            ("测试.example。", DNSName("xn--0zwm56d.example")),
            # Looks like an IP address but isn't one
            ("192.0.2.10.5", DNSName("192.0.2.10.5")),
            # IP addresses, including an IPv6 address that is not in its compressed form
            ("192.0.2.10", IPAddress(ip_address("192.0.2.10"))),
            ("2001:db8::1", IPAddress(ip_address("2001:db8::1"))),
            ("2001:0db8:0000:0000:0000:0000:0000:0001", IPAddress(ip_address("2001:db8::1"))),
        ],
    )
    def test(self, server_name_indication: str, expected_subject: DNSName | IPAddress) -> None:
        assert _get_subject_for_validation(server_name_indication) == expected_subject

    @pytest.mark.parametrize("server_name_indication", [".", "www.example.com.."])
    def test_invalid_hostname(self, server_name_indication: str) -> None:
        with pytest.raises(ValueError):
            _get_subject_for_validation(server_name_indication)
