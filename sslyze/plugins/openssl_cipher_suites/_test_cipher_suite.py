from dataclasses import dataclass

from nassl.base_ssl_client import ClientCertificateRequested
from nassl.ephemeral_key_info import EphemeralKeyInfo
from nassl.errors import OpenSSLError
from nassl.openssl_4_0_0.ssl_client import SslClient_OpenSSL_4_0_0

from sslyze.connection_helpers.tls_connection import (
    NO_SHARED_CIPHER_SUITE_OR_TLS_VERSION_TLS_ERRORS,
    PICKED_CIPHER_SUITE_FAILED_TLS_ERRORS,
    SslConnection,
)
from sslyze.errors import (
    ServerRejectedTlsHandshake,
    ServerTlsConfigurationNotSupported,
    TlsHandshakeTimedOut,
)
from sslyze.plugins.openssl_cipher_suites.cipher_suites import CipherSuite, get_rfc_name
from sslyze.server_connectivity import ServerConnectivityInfo, TlsVersionEnum


@dataclass(frozen=True)
class CipherSuiteAcceptedByServer:
    """
    ephemeral_key: The ephemeral key negotiated with the server when using (EC) DH cipher suites. None if the cipher
        suite does not use ephemeral keys or if the ephemeral key could not be retrieved.
    """

    cipher_suite: CipherSuite
    ephemeral_key: EphemeralKeyInfo | None


@dataclass(frozen=True)
class CipherSuiteRejectedByServer:
    cipher_suite: CipherSuite
    error_message: str


def _get_tls_connection_for_cipher_suites(
    server_connectivity_info: ServerConnectivityInfo, tls_version: TlsVersionEnum, cipher_suites: list[CipherSuite]
) -> SslConnection:
    # Get a connection that only offers the supplied cipher suites, which must all use the same OpenSSL version
    openssl_version = cipher_suites[0].supported_by_openssl_version
    assert all(suite.supported_by_openssl_version == openssl_version for suite in cipher_suites), "Should never happen"
    ssl_connection = server_connectivity_info.get_preconfigured_tls_connection(
        override_tls_version=tls_version, openssl_version=openssl_version
    )

    # Set the cipher suites in the client
    openssl_cipher_string = ":".join(cipher_suite.openssl_name for cipher_suite in cipher_suites)
    if tls_version == TlsVersionEnum.TLS_1_3:
        # OpenSSL provides a dedicated method for TLS 1.3
        if not isinstance(ssl_connection.ssl_client, SslClient_OpenSSL_4_0_0):
            raise RuntimeError("Should never happen")
        ssl_connection.ssl_client.set_ciphersuites(openssl_cipher_string)
    else:
        ssl_connection.ssl_client.set_cipher_list(openssl_cipher_string)

    return ssl_connection


# Number of cipher suites to offer when retrying after an inconclusive error
_RETRY_BATCH_SIZE = 10


def split_into_batches(cipher_suites: list[CipherSuite], batch_size: int) -> list[list[CipherSuite]]:
    return [cipher_suites[i : i + batch_size] for i in range(0, len(cipher_suites), batch_size)]


def find_cipher_suites_accepted_by_server(
    server_connectivity_info: ServerConnectivityInfo,
    tls_version: TlsVersionEnum,
    batch: list[CipherSuite],
    is_retry: bool = False,
) -> list[CipherSuiteAcceptedByServer | CipherSuiteRejectedByServer]:
    """Test multiple cipher suites, which must all use the same OpenSSL version, using as few connections as possible.

    All the cipher suites are offered at once, then the one picked by the server is removed, and so on until the server
    rejects the remaining ones. Hence the number of connections depends on the number of cipher suites supported by the
    server, instead of the number of cipher suites to test. Connections are opened one at a time.
    See also https://github.com/nabla-c0d3/sslyze/issues/718.
    """
    try:
        result_for_picked_cipher_suite = _connect_with_batch(server_connectivity_info, tls_version, batch)

    except (ServerRejectedTlsHandshake, TlsHandshakeTimedOut) as e:
        # A timeout can also mean that the server does not support the TLS version at all; Amazon Cloudfront does that
        # with TLS 1.3. There's no easy way to differentiate this from a network glitch

        # If this is already a retry or if the batch only contained one cipher suite, then the server rejected the cipher
        # suite(s) of the batch
        if is_retry or len(batch) == 1 or e.error_message in NO_SHARED_CIPHER_SUITE_OR_TLS_VERSION_TLS_ERRORS:
            return [CipherSuiteRejectedByServer(cipher_suite=suite, error_message=e.error_message) for suite in batch]

        # If this is an inconclusive error on the first try for this batch, try again with smaller client hellos
        retry_results = []
        for smaller_batch in split_into_batches(batch, _RETRY_BATCH_SIZE):
            retry_results.extend(
                find_cipher_suites_accepted_by_server(
                    server_connectivity_info, tls_version, smaller_batch, is_retry=True
                )
            )
        return retry_results

    except _CannotTestAsBatch:
        # Test the cipher suites one by one
        individual_results = []
        for suite in batch:
            individual_results.extend(
                find_cipher_suites_accepted_by_server(server_connectivity_info, tls_version, [suite])
            )
        return individual_results

    # If we get here, the server picked one of the cipher suites of the batch
    all_results = [result_for_picked_cipher_suite]

    # Test the remaining cipher suites of the batch, if any
    remaining_batch = [suite for suite in batch if suite != result_for_picked_cipher_suite.cipher_suite]
    if remaining_batch:
        remaining_batch_results = find_cipher_suites_accepted_by_server(
            server_connectivity_info, tls_version, remaining_batch
        )
        all_results.extend(remaining_batch_results)

    return all_results


class _CannotTestAsBatch(Exception):
    """Raised when the outcome of a handshake cannot be attributed to one of the cipher suites that were offered."""


def _connect_with_batch(
    server_connectivity_info: ServerConnectivityInfo, tls_version: TlsVersionEnum, batch: list[CipherSuite]
) -> CipherSuiteAcceptedByServer | CipherSuiteRejectedByServer:
    """Offer all the cipher suites to the server and return the result for the one it picked."""
    ssl_connection = _get_tls_connection_for_cipher_suites(server_connectivity_info, tls_version, batch)
    try:
        ssl_connection.connect()

    except ClientCertificateRequested:
        # The server picked a cipher suite before requesting a client certificate
        pass

    except ServerTlsConfigurationNotSupported:
        # SSLyze rejected the handshake because the server's DH parameters were too weak, so the server did accept one
        # of the ephemeral DH cipher suites
        picked_cipher_suite = _get_picked_cipher_suite(ssl_connection, tls_version, batch)
        return CipherSuiteAcceptedByServer(cipher_suite=picked_cipher_suite, ephemeral_key=None)

    except ServerRejectedTlsHandshake as e:
        if e.error_message not in PICKED_CIPHER_SUITE_FAILED_TLS_ERRORS:
            raise

        # The handshake failed because of the cipher suite picked by the server
        picked_cipher_suite = _get_picked_cipher_suite(ssl_connection, tls_version, batch)
        return CipherSuiteRejectedByServer(cipher_suite=picked_cipher_suite, error_message=e.error_message)

    except OpenSSLError:
        if len(batch) == 1:
            # Unhandled OpenSSL error when testing a single cipher suite -> crash SSLyze
            raise
        else:
            raise _CannotTestAsBatch()

    finally:
        ssl_connection.close()

    # If we get here, the TLS handshake completed successfully -> retrieve the picked cipher suite
    picked_cipher_suite = _get_picked_cipher_suite(ssl_connection, tls_version, batch)
    return CipherSuiteAcceptedByServer(
        cipher_suite=picked_cipher_suite, ephemeral_key=ssl_connection.ssl_client.get_ephemeral_key()
    )


def _get_picked_cipher_suite(
    ssl_connection: SslConnection, tls_version: TlsVersionEnum, batch: list[CipherSuite]
) -> CipherSuite:
    """Return the cipher suite picked by the server, or raise _CannotTestAsBatch if OpenSSL does not know which one."""
    if len(batch) == 1:
        # The only cipher suite that was offered, even if OpenSSL cannot tell which cipher suite was negotiated
        return batch[0]

    negotiated_openssl_name = ssl_connection.ssl_client.get_current_cipher_name()
    if not negotiated_openssl_name:
        # With TLS 1.2 and below, the OpenSSL 1.1.1 and 4.0.0 clients do not return a name if the handshake was
        # interrupted after the server picked a cipher suite (client certificate required, DH parameters too weak, etc.);
        # the OpenSSL 1.0.2 client does
        raise _CannotTestAsBatch()

    # If we get here, OpenSSL returned the name of the cipher suite that was negotiated with the server
    negotiated_name = get_rfc_name(tls_version, negotiated_openssl_name)
    for cipher_suite in batch:
        # Compare the RFC names because OpenSSL can have multiple names for the same cipher suite
        if cipher_suite.name == negotiated_name:
            return cipher_suite

    raise RuntimeError(f"Should never happen: negotiated cipher suite {negotiated_openssl_name} was not offered")
