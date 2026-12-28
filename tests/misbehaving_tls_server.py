"""A local server that mimics how Java and wolfSSL reject a ClientHello when they support none of the offered groups.

Most TLS servers send a handshake_failure alert, but these two do not, which used to crash SSLyze. The OpenSSL servers
used by the other tests cannot reproduce this. See also https://github.com/nabla-c0d3/sslyze/pull/757.
"""

import socketserver
from enum import Enum
from threading import Thread

_HANDSHAKE_FAILURE_ALERT = bytes.fromhex("15 0303 0002 02 28")
_UNEXPECTED_MESSAGE_ALERT = bytes.fromhex("15 0303 0002 02 0a")
_SUPPORTED_VERSIONS_WITH_ONLY_TLS_1_3 = bytes.fromhex("002b 0003 02 0304")
_HELLO_RETRY_REQUEST_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


class TlsLibraryEnum(Enum):
    JAVA = "JAVA"
    WOLFSSL_BEFORE_5_9_4 = "WOLFSSL_BEFORE_5_9_4"


def _get_wolfssl_rejection(client_hello: bytes) -> bytes:
    if _SUPPORTED_VERSIONS_WITH_ONLY_TLS_1_3 not in client_hello:
        return _HANDSHAKE_FAILURE_ALERT

    # With TLS 1.3, wolfSSL requests a group that the client did not offer
    session_id = client_hello[44:76]
    return (
        bytes.fromhex("16 0303 0058 02 000054 0303")
        + _HELLO_RETRY_REQUEST_RANDOM
        + bytes([len(session_id)])
        + session_id
        + bytes.fromhex("1301 00 000c")  # TLS_AES_128_GCM_SHA256, no compression, length of the extensions
        + bytes.fromhex("002b 0002 0304")  # supported_versions: TLS 1.3
        + bytes.fromhex("0033 0002 0016")  # key_share: secp256k1
    )


class ServerRejectingAllGroups(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, tls_library_to_mimic: TlsLibraryEnum) -> None:
        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                client_hello = self.request.recv(16384)
                if tls_library_to_mimic == TlsLibraryEnum.JAVA:
                    self.request.sendall(_UNEXPECTED_MESSAGE_ALERT)
                else:
                    self.request.sendall(_get_wolfssl_rejection(client_hello))

                # Wait for the client to close the connection so that it receives the rejection
                while self.request.recv(4096):
                    pass

        self.hostname = "localhost"
        self.ip_address = "127.0.0.1"
        super().__init__((self.ip_address, 0), Handler)
        self.port = self.server_address[1]

    def __enter__(self) -> "ServerRejectingAllGroups":  # noqa: PYI034
        Thread(target=self.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *args: object) -> None:
        self.shutdown()
        self.server_close()

    def handle_error(self, request: object, client_address: object) -> None:
        # The client can reset the connection
        pass
