import socketserver
import ssl
from threading import Thread
from typing import ClassVar

from sslyze.connection_helpers.opportunistic_tls_helpers import ProtocolWithOpportunisticTlsEnum
from tests.openssl_server import DEFAULT_SERVER_CERTIFICATE_PATH, DEFAULT_SERVER_KEY_PATH


class OpportunisticTlsServer(socketserver.ThreadingTCPServer):
    """A minimal server that supports upgrading to TLS and records the commands it receives.

    The reply to any command (or the initial "GREETING") can be overridden; an empty reply means the command is ignored.
    """

    # To be defined in subclasses
    PROTOCOL: ClassVar[ProtocolWithOpportunisticTlsEnum]
    START_TLS_COMMAND: ClassVar[str]
    CLOSE_SESSION_COMMAND: ClassVar[str]
    DEFAULT_REPLIES: ClassVar[dict[str, bytes]]

    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        *,
        replies: dict[str, bytes] | None = None,
        tls_version: ssl.TLSVersion | None = None,
        should_close_after_handshake: bool = False,
    ) -> None:
        super().__init__(("127.0.0.1", 0), _RequestHandler)
        self.hostname = "localhost"
        self.ip_address, self.port = self.socket.getsockname()

        # Start with the default replies and then override the ones supplied by the test
        self.replies = self.DEFAULT_REPLIES.copy()
        if replies:
            self.replies.update(replies)

        self.should_close_after_handshake = should_close_after_handshake
        self.ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_context.load_cert_chain(DEFAULT_SERVER_CERTIFICATE_PATH, DEFAULT_SERVER_KEY_PATH)
        if tls_version:
            self.ssl_context.minimum_version = tls_version
            self.ssl_context.maximum_version = tls_version

        self.commands_received_in_plaintext: list[str] = []
        self.commands_received_over_tls: list[str] = []

    def __enter__(self) -> "OpportunisticTlsServer":  # noqa: PYI034
        Thread(target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return self

    def __exit__(self, *args: object) -> None:
        self.shutdown()
        self.server_close()


class _RequestHandler(socketserver.BaseRequestHandler):
    server: OpportunisticTlsServer

    def handle(self) -> None:
        sock = self.request
        # Longer than SSLyze's default network timeout, so that SSLyze always times out first
        sock.settimeout(10)
        received_commands = self.server.commands_received_in_plaintext
        try:
            sock.sendall(self.server.replies["GREETING"])

            # SSLyze waits for the reply to each command, so one recv() returns one command
            while data := sock.recv(1024):
                # Ignore the "." tag that SSLyze puts before IMAP commands
                command = data.decode("ascii", errors="replace").strip().upper().removeprefix(". ")
                if command.startswith("EHLO "):
                    command = "EHLO"
                received_commands.append(command)
                reply = self.server.replies.get(command, b"502 Command not implemented\r\n")
                sock.sendall(reply)

                if command == self.server.CLOSE_SESSION_COMMAND and reply:
                    return
                if command == self.server.START_TLS_COMMAND and reply == self.server.DEFAULT_REPLIES[command]:
                    sock = self.server.ssl_context.wrap_socket(sock, server_side=True)
                    received_commands = self.server.commands_received_over_tls
                    if self.server.should_close_after_handshake:
                        return
        except OSError:
            # Some of the TLS handshakes are expected to fail (unsupported cipher suites, etc.)
            pass
        finally:
            sock.close()


class SmtpServer(OpportunisticTlsServer):
    PROTOCOL = ProtocolWithOpportunisticTlsEnum.SMTP
    START_TLS_COMMAND = "STARTTLS"
    CLOSE_SESSION_COMMAND = "QUIT"
    DEFAULT_REPLIES: ClassVar[dict[str, bytes]] = {
        "GREETING": b"220 localhost ESMTP\r\n",
        "EHLO": b"250-localhost\r\n250-8BITMIME\r\n250 STARTTLS\r\n",
        "STARTTLS": b"220 2.0.0 Ready to start TLS\r\n",
        "QUIT": b"221 2.0.0 Bye\r\n",
    }


class ImapServer(OpportunisticTlsServer):
    PROTOCOL = ProtocolWithOpportunisticTlsEnum.IMAP
    START_TLS_COMMAND = "STARTTLS"
    CLOSE_SESSION_COMMAND = "LOGOUT"
    DEFAULT_REPLIES: ClassVar[dict[str, bytes]] = {
        "GREETING": b"* OK IMAP4rev1 ready\r\n",
        "STARTTLS": b". OK Begin TLS negotiation now\r\n",
        "LOGOUT": b"* BYE Logging out\r\n. OK LOGOUT completed\r\n",
    }


class Pop3Server(OpportunisticTlsServer):
    PROTOCOL = ProtocolWithOpportunisticTlsEnum.POP3
    START_TLS_COMMAND = "STLS"
    CLOSE_SESSION_COMMAND = "QUIT"
    DEFAULT_REPLIES: ClassVar[dict[str, bytes]] = {
        "GREETING": b"+OK POP3 ready\r\n",
        "STLS": b"+OK Begin TLS negotiation\r\n",
        "QUIT": b"+OK Bye\r\n",
    }


class FtpServer(OpportunisticTlsServer):
    PROTOCOL = ProtocolWithOpportunisticTlsEnum.FTP
    START_TLS_COMMAND = "AUTH TLS"
    CLOSE_SESSION_COMMAND = "QUIT"
    DEFAULT_REPLIES: ClassVar[dict[str, bytes]] = {
        "GREETING": b"220 FTP ready\r\n",
        "AUTH TLS": b"234 Proceed with negotiation\r\n",
        "QUIT": b"221 Goodbye\r\n",
    }
