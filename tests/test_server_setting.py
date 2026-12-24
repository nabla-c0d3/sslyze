import pytest

from sslyze import InvalidServerHostnameError, ServerNetworkLocation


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
