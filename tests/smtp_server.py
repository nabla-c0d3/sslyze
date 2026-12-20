import socketserver
import ssl
from threading import Thread

from tests.openssl_server import DEFAULT_SERVER_CERTIFICATE_PATH, DEFAULT_SERVER_KEY_PATH

_DEFAULT_REPLIES = {
    "GREETING": b"220 localhost ESMTP\r\n",
    "EHLO": b"250-localhost\r\n250-8BITMIME\r\n250 STARTTLS\r\n",
    "STARTTLS": b"220 2.0.0 Ready to start TLS\r\n",
    "QUIT": b"221 2.0.0 Bye\r\n",
}


class SmtpServer(socketserver.ThreadingTCPServer):
    """A minimal SMTP server that supports STARTTLS and records the commands it receives.

    The reply to any command (or the initial "GREETING") can be overridden; an empty reply means the command is ignored.
    """

    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        *,
        replies: dict[str, bytes] | None = None,
        tls_version: ssl.TLSVersion | None = None,
        should_close_after_handshake: bool = False,
    ) -> None:
        super().__init__(("127.0.0.1", 0), _SmtpRequestHandler)
        self.hostname = "localhost"
        self.ip_address, self.port = self.socket.getsockname()

        self.replies = _DEFAULT_REPLIES | (replies or {})
        self.should_close_after_handshake = should_close_after_handshake
        self.ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_context.load_cert_chain(DEFAULT_SERVER_CERTIFICATE_PATH, DEFAULT_SERVER_KEY_PATH)
        if tls_version:
            self.ssl_context.minimum_version = tls_version
            self.ssl_context.maximum_version = tls_version

        self.commands_received_in_plaintext: list[str] = []
        self.commands_received_over_tls: list[str] = []

    def __enter__(self) -> "SmtpServer":  # noqa: PYI034
        Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return self

    def __exit__(self, *args: object) -> None:
        self.shutdown()
        self.server_close()


class _SmtpRequestHandler(socketserver.BaseRequestHandler):
    server: SmtpServer

    def handle(self) -> None:
        sock = self.request
        # Longer than SSLyze's default network timeout, so that SSLyze always times out first
        sock.settimeout(10)
        received_commands = self.server.commands_received_in_plaintext
        try:
            sock.sendall(self.server.replies["GREETING"])

            # SSLyze waits for the reply to each command, so one recv() returns one command
            while data := sock.recv(1024):
                command = data.decode("ascii", errors="replace").strip().upper().partition(" ")[0]
                received_commands.append(command)
                reply = self.server.replies.get(command, b"502 5.5.1 Command not implemented\r\n")
                sock.sendall(reply)

                if command == "QUIT" and reply:
                    return
                if command == "STARTTLS" and reply.startswith(b"220"):
                    sock = self.server.ssl_context.wrap_socket(sock, server_side=True)
                    received_commands = self.server.commands_received_over_tls
                    if self.server.should_close_after_handshake:
                        return
        except OSError:
            # Some of the TLS handshakes are expected to fail (unsupported cipher suites, etc.)
            pass
        finally:
            sock.close()
