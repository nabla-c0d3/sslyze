import socket
import ssl
from pathlib import Path
from threading import Thread

from tests.openssl_server import (
    CLIENT_CA_PATH,
    DEFAULT_SERVER_CERTIFICATE_PATH,
    DEFAULT_SERVER_KEY_PATH,
    ClientAuthConfigEnum,
)

_IDLE_TIMEOUT_AFTER_HANDSHAKE = 30


class PythonTlsServer:
    """A basic TLS server built on Python's ssl module.

    Unlike the s_server binaries in tests.openssl_server, it runs on all platforms (including Windows). This was built to rely less on the s_server binaries for testing, as they can be buggy and unpredictable on Windows.
    """

    def __init__(
        self,
        *,
        server_certificate_path: Path = DEFAULT_SERVER_CERTIFICATE_PATH,
        server_key_path: Path = DEFAULT_SERVER_KEY_PATH,
        client_auth_config: ClientAuthConfigEnum = ClientAuthConfigEnum.DISABLED,
        maximum_tls_version: ssl.TLSVersion | None = None,
        minimum_tls_version: ssl.TLSVersion | None = None,
        should_close_after_handshake: bool = False,
        should_allow_insecure_algorithms: bool = False,
        cipher_string: str | None = None,
    ) -> None:
        self.hostname = "localhost"
        self.ip_address = "127.0.0.1"
        self.port = 0  # Set when the server starts

        self._should_close_after_handshake = should_close_after_handshake
        self._ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

        if cipher_string:
            # The cipher string does not apply to TLS 1.3 cipher suites
            if maximum_tls_version and maximum_tls_version > ssl.TLSVersion.TLSv1_2:
                raise ValueError("cipher_string requires maximum_tls_version to be TLS 1.2 or below")
        else:
            cipher_string = "DEFAULT"

        if should_allow_insecure_algorithms or (maximum_tls_version and maximum_tls_version < ssl.TLSVersion.TLSv1_2):
            # OpenSSL 3's default security level rejects TLS 1.0, TLS 1.1 and SHA1-signed certificates; lower it so these
            # can be used. This must be done before loading the certificate
            cipher_string += ":@SECLEVEL=0"

        self._ssl_context.set_ciphers(cipher_string)

        self._ssl_context.load_cert_chain(server_certificate_path, server_key_path)

        if maximum_tls_version:
            self._ssl_context.maximum_version = maximum_tls_version
        if minimum_tls_version:
            self._ssl_context.minimum_version = minimum_tls_version

        # Client certificates are validated against the client CA used by the s_server wrappers in tests.openssl_server
        if client_auth_config != ClientAuthConfigEnum.DISABLED:
            self._ssl_context.load_verify_locations(CLIENT_CA_PATH)
            self._ssl_context.verify_mode = (
                ssl.CERT_REQUIRED if client_auth_config == ClientAuthConfigEnum.REQUIRED else ssl.CERT_OPTIONAL
            )
        self._listening_socket: socket.socket | None = None
        self._accept_thread: Thread | None = None

    def __enter__(self) -> "PythonTlsServer":  # noqa: PYI034
        # Let the OS pick an available port
        self._listening_socket = socket.create_server((self.ip_address, 0))
        self.port = self._listening_socket.getsockname()[1]

        self._accept_thread = Thread(target=self._accept_connections, daemon=True)
        self._accept_thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        if self._listening_socket:
            try:
                # On Linux, close() alone does not wake up the thread blocked in accept()
                self._listening_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                # macOS and Windows raise ENOTCONN for a listening socket
                pass
            self._listening_socket.close()
        if self._accept_thread:
            self._accept_thread.join(timeout=5)

    def _accept_connections(self) -> None:
        assert self._listening_socket
        while True:
            try:
                client_socket, _ = self._listening_socket.accept()
            except OSError:
                # The listening socket was closed
                return
            Thread(target=self._handle_connection, args=(client_socket,), daemon=True).start()

    def _handle_connection(self, client_socket: socket.socket) -> None:
        client_socket.settimeout(5)
        try:
            with self._ssl_context.wrap_socket(client_socket, server_side=True) as tls_socket:
                if self._should_close_after_handshake:
                    return

                # Keep the connection open until the client closes it; the timeout must be longer than SSLyze's default
                # network timeout so that SSLyze, which can rely on its own reads timing out, always times out first
                tls_socket.settimeout(_IDLE_TIMEOUT_AFTER_HANDSHAKE)
                while tls_socket.recv(1024):
                    pass
        except (OSError, ssl.SSLError):
            # Most of the connections sent by SSLyze are expected to fail (unsupported cipher suites, etc.)
            pass
        finally:
            client_socket.close()
