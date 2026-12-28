import socket
import time
from enum import Enum
from http.client import HTTPException
from pathlib import Path

from nassl.base_ssl_client import BaseSslClient, ClientCertificateRequested, OpenSslVerifyEnum, TlsVersionEnum
from nassl.errors import OpenSSLError
from nassl.openssl_1_0_2.ssl_client import SslClient_OpenSSL_1_0_2
from nassl.openssl_1_1_1.ssl_client import SslClient_OpenSSL_1_1_1
from nassl.openssl_4_0_0.ssl_client import SslClient_OpenSSL_4_0_0

from sslyze.connection_helpers.http_response_parser import HttpResponseParser, NotAValidHttpResponseError
from sslyze.connection_helpers.opportunistic_tls_helpers import (
    OpportunisticTlsError,
    _OpportunisticTlsHelper,
    get_opportunistic_tls_helper,
)
from sslyze.errors import (
    ConnectionToHttpProxyFailed,
    ConnectionToHttpProxyTimedOut,
    ConnectionToServerFailed,
    ConnectionToServerTimedOut,
    HttpProxyRejectedConnection,
    ServerRejectedConnection,
    ServerRejectedOpportunisticTlsNegotiation,
    ServerRejectedTlsHandshake,
    ServerTlsConfigurationNotSupported,
    TlsHandshakeTimedOut,
)
from sslyze.server_setting import (
    ConnectionTypeEnum,
    ServerNetworkConfiguration,
    ServerNetworkLocation,
    _get_authority,
)


class OpenSslVersionEnum(Enum):
    """The OpenSSL versions available in nassl for TLS connections."""

    OPENSSL_1_0_2 = 1
    OPENSSL_1_1_1 = 2
    OPENSSL_4_0_0 = 3


def _open_socket_for_direct_connection(server_location: ServerNetworkLocation, network_timeout: int) -> socket.socket:
    assert server_location.ip_address
    # Exceptions get caught/processed by the caller
    return socket.create_connection((server_location.ip_address, server_location.port), timeout=network_timeout)


class _ConnectionToHttpProxyTimedOut(Exception):
    pass


class _HttpProxyRejectedConnection(Exception):
    pass


class _ConnectionToHttpProxyFailed(Exception):
    pass


def _open_socket_for_connection_via_http_proxy(
    server_location: ServerNetworkLocation, network_timeout: int
) -> socket.socket:
    assert server_location.http_proxy_settings
    try:
        sock = socket.create_connection(
            (server_location.http_proxy_settings.hostname, server_location.http_proxy_settings.port),
            timeout=network_timeout,
        )

        # Send a CONNECT request with the host we want to tunnel to
        target = _get_authority(server_location.hostname, server_location.port)
        # The Host header is mandatory with HTTP 1.1; some proxies (such as Apache) reject the request without it
        connect_request = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
        proxy_authorization_header = server_location.http_proxy_settings.proxy_authorization_header
        if proxy_authorization_header is not None:
            connect_request += f"Proxy-Authorization: Basic {proxy_authorization_header}\r\n"
        sock.sendall(f"{connect_request}\r\n".encode())
        http_response = HttpResponseParser.parse_from_socket(sock)
    except TimeoutError:
        raise _ConnectionToHttpProxyTimedOut()
    except ConnectionError:
        raise _HttpProxyRejectedConnection("The HTTP proxy rejected the connection")
    except OSError:
        raise _ConnectionToHttpProxyFailed()
    except (HTTPException, NotAValidHttpResponseError):
        raise _HttpProxyRejectedConnection("The HTTP proxy did not return a valid HTTP response")

    # Check if the proxy was able to connect to the host
    if http_response.status != 200:
        raise _HttpProxyRejectedConnection("The HTTP proxy rejected the CONNECT request")

    return sock


def _open_socket(server_location: ServerNetworkLocation, network_timeout: int) -> socket.socket:
    if server_location.connection_type == ConnectionTypeEnum.VIA_HTTP_PROXY:
        return _open_socket_for_connection_via_http_proxy(server_location, network_timeout)
    elif server_location.connection_type == ConnectionTypeEnum.DIRECT:
        return _open_socket_for_direct_connection(server_location, network_timeout)
    else:
        raise ValueError()


_HANDSHAKE_REJECTED_TLS_ERRORS = {
    "excessive message size": "TLS error: excessive message size",
    "bad mac decode": "TLS error: bad mac decode",
    "wrong version number": "TLS error: wrong version number",
    "no cipher match": "TLS error: no cipher match",
    "bad decompression": "TLS error: bad decompression",
    "peer error no cipher": "TLS error: peer error no cipher",
    "no cipher list": "TLS error: no ciphers list",
    "insufficient security": "TLS error: insufficient security",
    "block type is not 01": "TLS error: block type is not 01",  # Actually an RSA error
    "wrong ssl version": "TLS error: wrong SSL version",
    # Returned by OpenSSL 1.1.1 and later when the server replied with a TLS version the client did not enable
    "unsupported protocol": "TLS error: unsupported protocol",
    "digest check failed": "TLS error: digest check failed",
    "sslv3 alert handshake failure": "TLS alert: handshake failure",
    "tls alert handshake failure": "TLS alert: handshake failure",
    "tlsv1 alert protocol version": "TLS alert: protocol version ",
    "tlsv1 alert decrypt error": "TLS alert: Decrypt error",
    "tlsv1 alert decode error": "TLS alert: Decode error",
    "Connection was shut down by peer": "Server closed the connection during the TLS handshake",
    # https://github.com/nabla-c0d3/sslyze/issues/562
    "bad record mac": "TLS alert: bad record mac",
    "tlsv1 alert internal error": "TLS alert: Internal error",
    "illegal padding": "TLS alert: Illegal padding",
    "invalid padding": "TLS alert: Invalid padding",
    # illegal parameter is sometimes used by server to reject an invalid client certificate
    # https://github.com/nabla-c0d3/sslyze/issues/555
    "illegal parameter": "TLS alert: Illegal parameter",
    # Error returned by OpenSSL when the server didn't return a certificate that can work with the cipher suites
    # enabled in the client; for example client only supports EC cipher suites but server returned an RSA certificate
    "wrong certificate type": "Server returned wrong certificate type",
    "invalid encoding": "TLS error: Invalid encoding",
    "certificate unknown": "TLS alert: certificate unknown",
    # Some servers intermittently send invalid or unexpected data during the handshake
    # https://github.com/nabla-c0d3/sslyze/issues/717
    "ssl3_read_bytes:unexpected message": "TLS error: unexpected message",
    "ssl3_read_bytes:invalid alert": "TLS error: invalid alert",
    # Java servers reject a ClientHello without a group they support with this alert instead of handshake_failure
    # https://github.com/nabla-c0d3/sslyze/pull/757
    "alert unexpected message": "TLS alert: unexpected message",
    # wolfSSL servers before 5.9.4 reply to such a ClientHello with a HelloRetryRequest for a group that was not offered
    # https://github.com/nabla-c0d3/sslyze/pull/757
    "bad key share": "TLS error: bad key share",
}


# The errors below mean that the server processed the client hello and did not accept any of the cipher suites, or
# the TLS version. The other errors (from above) could have a different cause (network glitch, server that cannot handle a
# large client hello, issue with the specific cipher suite or certificate that was picked, etc.)
# When adding an error above, also add it here if it fits; if it is left out, it is treated as inconclusive, which is
# safe but uses more connections when scanning for cipher suites
NO_SHARED_CIPHER_SUITE_OR_TLS_VERSION_TLS_ERRORS = {
    _HANDSHAKE_REJECTED_TLS_ERRORS[openssl_error]
    for openssl_error in [
        "sslv3 alert handshake failure",
        "tls alert handshake failure",
        "insufficient security",
        # SSL 2.0 server that does not support any of the cipher suites
        "peer error no cipher",
        "no cipher list",
        # The server does not support the TLS version
        "tlsv1 alert protocol version",
        "wrong version number",
        "wrong ssl version",
        "unsupported protocol",
    ]
}

# The errors below mean that the server picked one of the cipher suites offered by the client, but the handshake then
# failed because of that specific cipher suite (for example, a misconfigured server that sends a certificate that cannot
# be used with it). They say nothing about the other cipher suites offered by the client
PICKED_CIPHER_SUITE_FAILED_TLS_ERRORS = {
    _HANDSHAKE_REJECTED_TLS_ERRORS[openssl_error]
    for openssl_error in [
        "wrong certificate type",
        "certificate unknown",
        "tlsv1 alert decrypt error",
    ]
}


# The groups offered by the OpenSSL 4.0.0 client for TLS 1.3: the groups of the OpenSSL 1.1.1 client plus the
# post-quantum/hybrid groups, as some servers only accept one of them
# https://github.com/nabla-c0d3/sslyze/issues/755
# Key shares (the "*" prefix) are sent for:
# - X25519MLKEM768 and X25519, as sending only an X25519 key share makes some servers send a HelloRetryRequest for
#   X25519MLKEM768 and then reject early data
# - SecP256r1MLKEM768, as some servers (such as tls13.1d.pw) intermittently fail the handshake if this group is offered
#   without a key share
_TLS_1_3_GROUPS_FOR_OPENSSL_4_0_0 = (
    "*X25519MLKEM768:*x25519:secp256r1:x448:secp521r1:secp384r1"
    ":*SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM512:MLKEM768:MLKEM1024"
)


class NoCiphersAvailableBugInSSlyze(Exception):
    """Should never happen."""


class SslConnection:
    """SSL connection that handles error processing, including retries when receiving timeouts.

    This it the base class to use to connect to a server in order to scan it.
    """

    def __init__(
        self,
        server_location: ServerNetworkLocation,
        network_configuration: ServerNetworkConfiguration,
        tls_version: TlsVersionEnum,
        should_ignore_client_auth: bool,
        openssl_version: OpenSslVersionEnum | None = None,
        ca_certificates_path: Path | None = None,
        should_enable_server_name_indication: bool = True,
    ) -> None:
        self._server_location = server_location
        self._network_configuration = network_configuration
        self._opportunistic_tls_helper: _OpportunisticTlsHelper | None = None

        # Auto-select the OpenSSL version based on the TLS version if not specified
        final_openssl_version: OpenSslVersionEnum
        if openssl_version is None:
            if tls_version == TlsVersionEnum.TLS_1_3:
                # The OpenSSL 4.0.0 client is needed for servers that only accept post-quantum/hybrid groups (such as
                # X25519MLKEM768), which the OpenSSL 1.1.1 client cannot offer
                final_openssl_version = OpenSslVersionEnum.OPENSSL_4_0_0
            elif tls_version == TlsVersionEnum.TLS_1_2:
                final_openssl_version = OpenSslVersionEnum.OPENSSL_1_1_1
            else:
                final_openssl_version = OpenSslVersionEnum.OPENSSL_1_0_2
        else:
            final_openssl_version = openssl_version

        self.ssl_client: BaseSslClient
        if tls_version == TlsVersionEnum.TLS_1_3 and final_openssl_version == OpenSslVersionEnum.OPENSSL_1_0_2:
            raise ValueError("Cannot use OpenSSL 1.0.2 with TLS 1.3")
        elif (
            tls_version in [TlsVersionEnum.SSL_2_0, TlsVersionEnum.SSL_3_0]
            and final_openssl_version != OpenSslVersionEnum.OPENSSL_1_0_2
        ):
            raise ValueError("Cannot use OpenSSL 1.1.1 or 4.0.0 with SSL 2.0 or 3.0")

        ssl_client_cls: type[BaseSslClient]
        if final_openssl_version == OpenSslVersionEnum.OPENSSL_1_0_2:
            ssl_client_cls = SslClient_OpenSSL_1_0_2
        elif final_openssl_version == OpenSslVersionEnum.OPENSSL_1_1_1:
            ssl_client_cls = SslClient_OpenSSL_1_1_1
        elif final_openssl_version == OpenSslVersionEnum.OPENSSL_4_0_0:
            ssl_client_cls = SslClient_OpenSSL_4_0_0
        else:
            raise ValueError(f"Unexpected OpenSSL version: {final_openssl_version}")

        if network_configuration.tls_client_auth_credentials:
            # A client certificate and private key were provided
            self.ssl_client = ssl_client_cls(
                tls_version=tls_version,
                ssl_verify=OpenSslVerifyEnum.NONE,
                ssl_verify_locations=ca_certificates_path,
                client_certificate_chain=network_configuration.tls_client_auth_credentials.certificate_chain_path,
                client_key=network_configuration.tls_client_auth_credentials.key_path,
                client_key_type=network_configuration.tls_client_auth_credentials.key_type,
                client_key_password=network_configuration.tls_client_auth_credentials.key_password,
                ignore_client_authentication_requests=False,
            )
        else:
            # No client cert and key
            self.ssl_client = ssl_client_cls(
                tls_version=tls_version,
                ssl_verify=OpenSslVerifyEnum.NONE,
                ssl_verify_locations=ca_certificates_path,
                ignore_client_authentication_requests=should_ignore_client_auth,
            )

        # And a default cipher list to make the client hello smaller so we don't run into
        # https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=665452
        if tls_version != TlsVersionEnum.TLS_1_3:
            self.ssl_client.set_cipher_list("HIGH:MEDIUM:-aNULL:-eNULL:-3DES:-SRP:-PSK:-CAMELLIA")

        if tls_version == TlsVersionEnum.TLS_1_3 and isinstance(self.ssl_client, SslClient_OpenSSL_4_0_0):
            # SslClient_OpenSSL_4_0_0.set_groups_list() cannot mark the groups to send key shares for
            # TODO(AD) : Add this capability to nassl
            self.ssl_client._ssl.set1_groups_list(_TLS_1_3_GROUPS_FOR_OPENSSL_4_0_0)

        # Add Server Name Indication, which is not available in SSL 2.0
        if should_enable_server_name_indication and tls_version != TlsVersionEnum.SSL_2_0:
            self.ssl_client.set_tlsext_host_name(network_configuration.tls_server_name_indication)

    def _do_pre_handshake(self) -> None:
        try:
            sock = _open_socket(self._server_location, self._network_configuration.network_timeout)
        # Re-raise any proxy error with additional context/info
        except _ConnectionToHttpProxyTimedOut:
            raise ConnectionToHttpProxyTimedOut(
                server_location=self._server_location,
                network_configuration=self._network_configuration,
                error_message="Connection to HTTP Proxy timed out",
            )
        except _HttpProxyRejectedConnection as e:
            raise HttpProxyRejectedConnection(
                server_location=self._server_location,
                network_configuration=self._network_configuration,
                error_message=e.args[0],
            )
        except _ConnectionToHttpProxyFailed:
            raise ConnectionToHttpProxyFailed(
                server_location=self._server_location,
                network_configuration=self._network_configuration,
                error_message="Connection to the HTTP proxy failed",
            )

        # Do the Opportunistic/StartTLS negotiation if needed
        if self._network_configuration.tls_opportunistic_encryption:
            self._opportunistic_tls_helper = get_opportunistic_tls_helper(
                self._network_configuration.tls_opportunistic_encryption,
                self._network_configuration.xmpp_to_hostname,
                self._network_configuration.smtp_ehlo_hostname,
            )
            try:
                self._opportunistic_tls_helper.prepare_socket_for_tls_handshake(sock)
            except OSError:
                # The SSL client does not own the socket yet so close() would not close it
                sock.close()
                raise
            except OpportunisticTlsError as e:
                sock.close()
                raise ServerRejectedOpportunisticTlsNegotiation(
                    server_location=self._server_location,
                    error_message=e.args[0],
                    network_configuration=self._network_configuration,
                )

        # Pass the connected socket to the SSL client
        self.ssl_client.set_underlying_socket(sock)

    def connect(self, should_retry_connection: bool = True) -> None:
        max_attempts_nb = self._network_configuration.network_max_retries if should_retry_connection else 1
        connection_attempts_nb = 0
        delay_for_next_attempt = 0

        # First try to connect to the server, and do retries if there are timeouts
        while True:
            # Sleep if it's a retry attempt
            time.sleep(delay_for_next_attempt)
            try:
                self._do_pre_handshake()
            except TimeoutError:
                # Attempt to retry connection if a network error occurred during connection or the handshake
                connection_attempts_nb += 1
                if connection_attempts_nb >= max_attempts_nb:
                    # Exhausted the number of retry attempts, give up
                    raise ConnectionToServerTimedOut(
                        server_location=self._server_location,
                        network_configuration=self._network_configuration,
                        error_message="Connection to the server timed out",
                    )
                elif connection_attempts_nb == 1:
                    # Start with a 1 second delay
                    delay_for_next_attempt = 1
                else:
                    # Exponential back off; cap maximum delay at 6 seconds
                    delay_for_next_attempt = min(6, 2 * delay_for_next_attempt)
            except ConnectionError:
                raise ServerRejectedConnection(
                    server_location=self._server_location,
                    network_configuration=self._network_configuration,
                    error_message="Server rejected the connection",
                )
            except OSError:
                # OSError is the parent class of all socket (ie. non-TLS) connection errors such as socket.timeout or
                # ConnectionError; hence this is the most generic error handler and should always be defined last
                raise ConnectionToServerFailed(
                    server_location=self._server_location,
                    network_configuration=self._network_configuration,
                    error_message="Connection to the server failed",
                )

            else:
                # No network error occurred
                break

        # After successfully connecting to the server, perform the TLS handshake
        try:
            self.ssl_client.do_handshake()

        except ClientCertificateRequested:
            # Server expected a client certificate and we didn't provide one
            raise
        except TimeoutError:
            # Network timeout, propagate the error
            raise TlsHandshakeTimedOut(
                server_location=self._server_location,
                network_configuration=self._network_configuration,
                error_message="Connection to server timed out during the TLS handshake",
            )
        except ConnectionError:
            raise ServerRejectedTlsHandshake(
                server_location=self._server_location,
                network_configuration=self._network_configuration,
                error_message="Server rejected the connection",
            )
        except OSError as e:
            # OSError is the parent of all (non-TLS) socket/connection errors so it should be last
            if "Nassl SSL handshake failed" in str(e.args):
                # Special error returned by nassl
                raise ServerRejectedTlsHandshake(
                    server_location=self._server_location,
                    network_configuration=self._network_configuration,
                    error_message="Server interrupted the TLS handshake",
                )
            # Unknown connection error
            raise
        except OpenSSLError as e:
            openssl_error_message = e.args[0]
            if "dh key too small" in openssl_error_message:
                # This is when SSLyze's OpenSSL rejects DH parameters (to protect against Logjam); this actually
                # means the server supports whatever cipher suite was used
                raise ServerTlsConfigurationNotSupported(
                    server_location=self._server_location,
                    network_configuration=self._network_configuration,
                    error_message="DH key too small",
                )

            if "no ciphers available" in openssl_error_message:
                # This one is returned by OpenSSL when a cipher set via set_cipher_list() is not actually supported
                # Should never happen (SSLyze bugs)
                raise NoCiphersAvailableBugInSSlyze(
                    f"Set a cipher that is not supported by nassl: {self.ssl_client.get_cipher_list()}"
                )

            for openssl_error, sslyze_error_msg in _HANDSHAKE_REJECTED_TLS_ERRORS.items():
                if openssl_error in openssl_error_message:
                    raise ServerRejectedTlsHandshake(
                        server_location=self._server_location,
                        network_configuration=self._network_configuration,
                        error_message=sslyze_error_msg,
                    )

            # Unknown SSL error if we get there
            raise

    def close(self) -> None:
        if self._opportunistic_tls_helper and self.ssl_client.is_handshake_completed():
            self._opportunistic_tls_helper.close_protocol_session_after_tls_handshake(self.ssl_client)
        self.ssl_client.shutdown()
