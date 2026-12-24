import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class InvalidServerStringError(Exception):
    """Exception raised when SSLyze was unable to parse a hostname:port string supplied via the command line."""

    server_string: str
    error_message: str


class CommandLineServerStringParser:
    """Utility class to parse a 'host:port{ip}' string taken from the command line into a valid (host,ip, port) tuple.
    Supports IPV6 addresses.

    The validity of the hostname itself is checked by ServerNetworkLocation, so it is the same for CLI and API users.
    """

    SERVER_STRING_ERROR_BAD_PORT = "Not a valid host:port"
    SERVER_STRING_ERROR_BAD_IP = "Not a valid IP address"

    @classmethod
    def parse_server_string(cls, server_str: str) -> tuple[str, str | None, int | None]:
        # The {ip} suffix is specific to SSLyze, so it has to be split off manually
        host_and_port, has_ip, ip_part = server_str.partition("{")
        ip = None
        if has_ip:
            if not ip_part.endswith("}"):
                raise InvalidServerStringError(server_string=server_str, error_message=cls.SERVER_STRING_ERROR_BAD_IP)
            ip_str = ip_part[:-1]
            if ip_str.startswith("[") and ip_str.endswith("]"):  # Optional brackets around an IPv6 address
                ip_str = ip_str[1:-1]
            try:
                ip = str(ipaddress.ip_address(ip_str))
            except ValueError:
                raise InvalidServerStringError(server_string=server_str, error_message=cls.SERVER_STRING_ERROR_BAD_IP)

        # What's left (host:port or [ipv6]:port) is the authority part of a URL
        try:
            parsed = urlsplit(f"//{host_and_port}")
            host, port = parsed.hostname, parsed.port
        except ValueError:  # Port not an int or out of range, unbalanced brackets, invalid IPv6 address
            raise InvalidServerStringError(server_string=server_str, error_message=cls.SERVER_STRING_ERROR_BAD_PORT)
        if not host or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            raise InvalidServerStringError(server_string=server_str, error_message=cls.SERVER_STRING_ERROR_BAD_PORT)

        if not socket.has_ipv6 and (":" in host or (ip and ":" in ip)):
            raise InvalidServerStringError(
                server_string=server_str, error_message="IPv6 is not supported on this platform"
            )

        return host, ip, port
