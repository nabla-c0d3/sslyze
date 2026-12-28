import ipaddress
import socket
from base64 import b64encode
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from urllib.parse import unquote, urlparse

from nassl.base_ssl_client import OpenSslFileTypeEnum
from nassl.openssl_1_1_1.ssl_client import SslClient_OpenSSL_1_1_1

from sslyze.connection_helpers.opportunistic_tls_helpers import ProtocolWithOpportunisticTlsEnum
from sslyze.errors import (
    InvalidServerHostnameError,
    InvalidServerNetworkConfigurationError,
    ServerHostnameCouldNotBeResolved,
)


@dataclass(frozen=True)
class HttpProxySettings:
    hostname: str
    port: int

    # The actual credentials to send to the proxy (not percent-encoded)
    basic_auth_user: str | None = None
    basic_auth_password: str | None = None

    def __post_init__(self) -> None:
        if self.basic_auth_user is None and self.basic_auth_password is None:
            return  # No Basic Auth

        # Basic Auth requires both a username and a password, which may be empty
        if not self.basic_auth_user:
            raise ValueError("No username configured for Basic Auth")
        if self.basic_auth_password is None:
            raise ValueError("No password configured for Basic Auth")

        # The proxy splits the credentials on the first colon; see RFC 7617
        if ":" in self.basic_auth_user:
            raise ValueError("The username for Basic Auth cannot contain a colon")

    @classmethod
    def from_url(cls, proxy_url: str) -> "HttpProxySettings":
        parsed_url = urlparse(proxy_url)
        if not parsed_url.netloc or not parsed_url.hostname:
            raise ValueError("Invalid Proxy URL")

        if parsed_url.scheme == "http":
            default_port = 80
        elif parsed_url.scheme == "https":
            default_port = 443
        else:
            raise ValueError("Invalid URL scheme")

        port = parsed_url.port if parsed_url.port else default_port

        # Special characters in the credentials have to be percent-encoded in the URL, but not in the credentials that are
        # sent to the proxy
        username = unquote(parsed_url.username) if parsed_url.username is not None else None
        password = unquote(parsed_url.password) if parsed_url.password is not None else None
        return cls(parsed_url.hostname, port, username, password)

    @property
    def proxy_authorization_header(self) -> str | None:
        if self.basic_auth_user is None or self.basic_auth_password is None:
            return None

        basic_auth_token = b64encode(f"{self.basic_auth_user}:{self.basic_auth_password}".encode())
        return basic_auth_token.decode("utf-8")


class ConnectionTypeEnum(str, Enum):
    DIRECT = "DIRECT"
    VIA_HTTP_PROXY = "VIA_HTTP_PROXY"


@dataclass(frozen=True)
class ServerNetworkLocation:
    """All the information needed to connect to a server.

    Attributes:
        hostname: The server's hostname.
        port: The server's TLS port number.
        connection_type: How sslyze should connect to the server: either directly, or via an HTTP proxy.
        ip_address: The server's IP address; only set if sslyze is connecting directly to the server. If no IP address
            is supplied and connection_type is set to DIRECT, sslyze will automatically lookup one IP address for the
            supplied hostname.
        http_proxy_settings: The HTTP proxy configuration to use in order to tunnel the scans through a proxy; only set
            if sslyze is connecting to the server via an HTTP proxy. The proxy will be responsible for looking up the
            server's IP address and connecting to it.
    """

    hostname: str  # TODO(AD): Should be None when no hostname is supplied (ie. only an IP address)
    port: int = 443

    # Set if SSLyze is directly connecting to the server ie. connection_type == DIRECT
    ip_address: str | None = None  # TODO(AD): Should be an IPv4Address or IPv6Address

    # Set if SSLyze is connecting via a proxy ie. connection_type == VIA_HTTP_PROXY
    http_proxy_settings: HttpProxySettings | None = None

    @property
    def display_string(self) -> str:
        """How to display this location to a user."""
        return _get_authority(self.hostname, self.port)

    @property
    def connection_type(self) -> ConnectionTypeEnum:
        if self.ip_address:
            return ConnectionTypeEnum.DIRECT
        elif self.http_proxy_settings:
            return ConnectionTypeEnum.VIA_HTTP_PROXY
        else:
            raise ValueError("Should never happen")

    def __post_init__(self) -> None:
        # Official workaround for frozen=True: https://docs.python.org/3/library/dataclasses.html#frozen-instances
        # Store the hostname in ACE format in the case the domain name is unicode
        if not self.hostname:
            raise InvalidServerHostnameError("No hostname was supplied")
        try:
            ace_hostname = self.hostname.encode("idna").decode("utf-8")
        except UnicodeError as e:
            # For example if one of the labels is empty or too long
            raise InvalidServerHostnameError(f"Invalid hostname {self.hostname!r}: {e}") from e
        object.__setattr__(self, "hostname", ace_hostname)

        if self.http_proxy_settings and self.ip_address:
            raise ValueError(
                "Cannot supply both ip_address and http_proxy_settings: when using an HTTP proxy, the proxy will lookup"
                "the server's IP address automatically."
            )

        if not self.ip_address and not self.http_proxy_settings:
            # Automatically lookup the IP address
            ip_address = _do_dns_lookup(self.hostname, self.port)
            object.__setattr__(self, "ip_address", ip_address)


def _get_authority(hostname: str, port: int) -> str:
    """Return the host:port string for the hostname, as found in a URL or in an HTTP CONNECT request."""
    return f"{_get_url_host(hostname)}:{port}"


def _get_url_host(hostname: str) -> str:
    """Return the hostname as found in a URL or in an HTTP Host header."""
    try:
        is_ipv6 = isinstance(ipaddress.ip_address(hostname), ipaddress.IPv6Address)
    except ValueError:
        is_ipv6 = False  # A domain name
    if not is_ipv6:
        return hostname

    # An IPv6 address must be within square brackets, and the % before a zone ID must be percent-encoded; see RFC 6874
    return f"[{hostname.replace('%', '%25')}]"


def _do_dns_lookup(hostname: str, port: int) -> str:
    try:
        addr_infos = socket.getaddrinfo(hostname, port, socket.AF_UNSPEC, socket.IPPROTO_IP)
    except (socket.gaierror, IndexError, ConnectionError):
        raise ServerHostnameCouldNotBeResolved(f"Could not resolve {hostname}")

    family, socktype, proto, canonname, sockaddr = addr_infos[0]

    # By default use the first DNS entry, IPv4 or IPv6
    tentative_ip_addr = sockaddr[0]

    # But try to use IPv4 if we have both IPv4 and IPv6 addresses, to work around buggy networks
    for family, socktype, proto, canonname, sockaddr in addr_infos:
        if family == socket.AF_INET:
            tentative_ip_addr = sockaddr[0]

    assert isinstance(tentative_ip_addr, str), "Should never happen"
    return tentative_ip_addr


@dataclass(frozen=True)
class ClientAuthenticationCredentials:
    """Everything needed by a client to perform SSL/TLS client authentication with the server.

    Attributes:
        certificate_chain_path: Path to the file containing the client's certificate.
        key_path: Path to the file containing the client's private key.
        key_password: The password to decrypt the private key.
        key_type: The format of the key file.
    """

    certificate_chain_path: Path
    key_path: Path
    key_password: str = ""
    key_type: OpenSslFileTypeEnum = OpenSslFileTypeEnum.PEM

    def __post_init__(self) -> None:
        # Try to load the cert and key in OpenSSL; will raise an exception if something is wrong
        SslClient_OpenSSL_1_1_1(
            client_certificate_chain=self.certificate_chain_path,
            client_key=self.key_path,
            client_key_type=self.key_type,
            client_key_password=self.key_password,
        )


@dataclass(frozen=True)
class ServerNetworkConfiguration:
    """Additional network settings to provide fine-grained control on how to connect to a specific server.

    Attributes:
        tls_server_name_indication: The hostname to set within the Server Name Indication TLS extension. A non-ASCII
            hostname will be converted to its IDNA format.
        tls_opportunistic_encryption: The protocol wrapped in TLS that the server expects. It allows SSLyze to figure out
            how to establish a (Start)TLS connection to the server and what kind of "hello" message
            (SMTP, XMPP, etc.) to send to the server after the handshake was completed. If not supplied, standard
            TLS will be used.
        tls_client_auth_credentials: The client certificate and private key needed to perform mutual authentication
            with the server. If not supplied, SSLyze will attempt to connect to the server without performing
            client authentication.
        xmpp_to_hostname: The hostname to set within the `to` attribute of the XMPP stream. If not supplied, the
            server's hostname will be used. Should only be set if the supplied `tls_opportunistic_encryption` is an
            XMPP protocol.
        http_user_agent: The User-Agent to send in HTTP requests. If not supplied, a default Chrome-like
            is used that includes SSLyze's version.
        smtp_ehlo_hostname: The hostname to set in the SMTP EHLO. If not supplied, the default of "sslyze.scan"
            will be used. Should only be set if the supplied `tls_opportunistic_encryption` is SMTP.
        network_timeout: The timeout (in seconds) to be used when attempting to establish a connection to the
            server.
        network_max_retries: The number of retries SSLyze will perform when attempting to establish a connection
            to the server.
    """

    tls_server_name_indication: str
    tls_opportunistic_encryption: ProtocolWithOpportunisticTlsEnum | None = None
    tls_client_auth_credentials: ClientAuthenticationCredentials | None = None

    xmpp_to_hostname: str | None = None
    smtp_ehlo_hostname: str | None = None
    http_user_agent: str | None = None

    network_timeout: int = 5
    network_max_retries: int = 3

    def __post_init__(self) -> None:
        if self.tls_opportunistic_encryption in [
            ProtocolWithOpportunisticTlsEnum.XMPP,
            ProtocolWithOpportunisticTlsEnum.XMPP_SERVER,
        ]:
            if not self.xmpp_to_hostname:
                # Official workaround for frozen: https://docs.python.org/3/library/dataclasses.html#frozen-instances
                # If no XMPP to hostname was supplied, use the ones from SNI
                object.__setattr__(self, "xmpp_to_hostname", self.tls_server_name_indication)
        else:
            if self.xmpp_to_hostname:
                raise InvalidServerNetworkConfigurationError("Can only specify xmpp_to for the XMPP StartTLS protocol.")

        if self.tls_opportunistic_encryption in [
            ProtocolWithOpportunisticTlsEnum.SMTP,
        ]:
            if not self.smtp_ehlo_hostname:
                object.__setattr__(self, "smtp_ehlo_hostname", "sslyze.scan")
        else:
            if self.smtp_ehlo_hostname:
                raise InvalidServerNetworkConfigurationError(
                    "Can only specify smtp_ehlo_hostname for the SMTP StartTLS protocol."
                )

        if self.tls_opportunistic_encryption and self.http_user_agent:
            raise InvalidServerNetworkConfigurationError(
                "Cannot specify both tls_opportunistic_encryption and http_user_agent"
            )

        # Store the SNI in ACE format in the case the domain name is unicode. This is done after setting xmpp_to_hostname
        # because XMPP uses the unicode domain name
        try:
            ace_server_name_indication = self.tls_server_name_indication.encode("idna").decode("utf-8")
        except UnicodeError as e:
            # For example if one of the labels is empty or too long
            raise InvalidServerNetworkConfigurationError(
                f"Invalid server name indication {self.tls_server_name_indication!r}: {e}"
            ) from e
        object.__setattr__(self, "tls_server_name_indication", ace_server_name_indication)

    @classmethod
    def default_for_server_location(cls, server_location: ServerNetworkLocation) -> "ServerNetworkConfiguration":
        return cls(tls_server_name_indication=server_location.hostname)
