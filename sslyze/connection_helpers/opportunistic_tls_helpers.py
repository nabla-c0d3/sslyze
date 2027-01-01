import re
import socket
import struct
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from contextlib import suppress
from enum import Enum
from smtplib import SMTP, SMTPException
from typing import ClassVar, Optional

from nassl.base_ssl_client import BaseSslClient, ClientCertificateRequested
from nassl.errors import OpenSSLError


class ProtocolWithOpportunisticTlsEnum(str, Enum):
    """The list of plaintext protocols supported by SSLyze for opportunistic TLS upgrade (such as STARTTLS).

    This allows SSLyze to figure out how to complete an SSL/TLS handshake with the server.
    """

    SMTP = "SMTP"
    XMPP = "XMPP"
    XMPP_SERVER = "XMPP_SERVER"
    FTP = "FTP"
    POP3 = "POP3"
    LDAP = "LDAP"
    IMAP = "IMAP"
    RDP = "RDP"
    POSTGRES = "POSTGRES"

    @classmethod
    def from_default_port(cls, port: int) -> Optional["ProtocolWithOpportunisticTlsEnum"]:
        """Given a port number, return the protocol that uses this port number by default."""
        try:
            return _DEFAULT_PORTS[port]
        except KeyError:
            return None


_DEFAULT_PORTS = {
    587: ProtocolWithOpportunisticTlsEnum.SMTP,
    25: ProtocolWithOpportunisticTlsEnum.SMTP,
    5222: ProtocolWithOpportunisticTlsEnum.XMPP,
    5269: ProtocolWithOpportunisticTlsEnum.XMPP_SERVER,
    109: ProtocolWithOpportunisticTlsEnum.POP3,
    110: ProtocolWithOpportunisticTlsEnum.POP3,
    143: ProtocolWithOpportunisticTlsEnum.IMAP,
    220: ProtocolWithOpportunisticTlsEnum.IMAP,
    21: ProtocolWithOpportunisticTlsEnum.FTP,
    3268: ProtocolWithOpportunisticTlsEnum.LDAP,
    389: ProtocolWithOpportunisticTlsEnum.LDAP,
    3389: ProtocolWithOpportunisticTlsEnum.RDP,
    5432: ProtocolWithOpportunisticTlsEnum.POSTGRES,
}


class OpportunisticTlsError(Exception):
    pass


# How long to wait for the server's response when ending the session, in seconds
_CLOSE_PROTOCOL_SESSION_TIMEOUT = 1.0

# Stop waiting for the end of a server's reply past this size, in bytes
_MAX_REPLY_SIZE = 65536


def _receive_until(sock: socket.socket, is_reply_complete: Callable[[bytes], bool]) -> bytes:
    """Read a reply that the server may send in several parts.

    What was received so far is returned if the server closes the connection, does not finish the reply within the
    socket's timeout, or sends a reply that is too long.
    """
    network_timeout = sock.gettimeout()
    assert network_timeout, "Should never happen"
    # The timeout is for the whole reply, so that a server that slowly sends an endless reply cannot block the scan
    deadline = time.monotonic() + network_timeout
    reply = b""
    try:
        while not is_reply_complete(reply) and len(reply) < _MAX_REPLY_SIZE:
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0:
                break
            sock.settimeout(remaining_time)
            data = sock.recv(4096)
            if not data:
                break
            reply += data
    except TimeoutError:
        if not reply:
            raise
    finally:
        sock.settimeout(network_timeout)
    return reply


class _OpportunisticTlsHelper(ABC):
    # How to tell the server that the session is over; None if there is nothing to send
    CLOSE_PROTOCOL_SESSION_CMD: ClassVar[bytes | None] = None

    @abstractmethod
    def prepare_socket_for_tls_handshake(self, sock: socket.socket) -> None:
        """Send the right protocol-specific requests to prepare the server for the TLS handshake."""

    def close_protocol_session_after_tls_handshake(self, ssl_client: BaseSslClient) -> None:
        """Send the right protocol-specific messages within the TLS channel to let the server know that the
        connection is about to be closed.

        Only called if the TLS handshake was completed. Must never raise an exception because of the server's behavior.
        """
        if self.CLOSE_PROTOCOL_SESSION_CMD is None:
            return

        sock = ssl_client.get_underlying_socket()
        assert sock, "Should never happen"

        # Best effort to cleanly close the connection;
        #  the server may have closed the connection, or a plugin may have left it in an unusable state
        with suppress(OSError, OpenSSLError, ClientCertificateRequested):
            sock.settimeout(_CLOSE_PROTOCOL_SESSION_TIMEOUT)
            ssl_client.write(self.CLOSE_PROTOCOL_SESSION_CMD)
            # Wait for the server's reply: closing the socket with unread data (including TLS 1.3 session tickets) sends
            # a TCP reset, which can make the server discard the command
            ssl_client.read(1024)


class _SmtpHelper(_OpportunisticTlsHelper):
    """Perform an SMTP StartTLS negotiation."""

    CLOSE_PROTOCOL_SESSION_CMD = b"QUIT\r\n"

    def __init__(self, smtp_ehlo_hostname: str):
        self._smtp_ehlo_hostname = smtp_ehlo_hostname

    def prepare_socket_for_tls_handshake(self, sock: socket.socket) -> None:
        # SMTP parsing has some complicated areas and some unusual but legal
        # server behavior - this code uses Python's smtplib to handle the protocol.
        smtp = SMTP(local_hostname=self._smtp_ehlo_hostname)
        smtp.sock = sock
        try:
            self._negotiate_starttls(smtp)
        except OpportunisticTlsError:
            # Best effort to send an SMTP QUIT to cleanly close the connection
            with suppress(SMTPException, OSError):
                sock.settimeout(_CLOSE_PROTOCOL_SESSION_TIMEOUT)
                smtp.quit()
            raise

    @staticmethod
    def _negotiate_starttls(smtp: SMTP) -> None:
        try:
            code, server_reply_as_bytes = smtp.getreply()
        except SMTPException as exc:
            raise OpportunisticTlsError(f"Unexpected error while performing the SMTP EHLO handshake: {exc!s}")

        if code != 220:
            server_reply_as_str = server_reply_as_bytes.decode(errors="replace")
            raise OpportunisticTlsError(
                f"Server did not send a '220 service ready' SMTP message: {server_reply_as_str}"
            )

        try:
            code, server_reply_as_bytes = smtp.ehlo()
        except SMTPException as exc:
            raise OpportunisticTlsError(f"Unexpected error while performing the SMTP EHLO handshake: {exc!s}")

        if code != 250:
            server_reply_as_str = server_reply_as_bytes.decode(errors="replace")
            raise OpportunisticTlsError(f"SMTP EHLO was rejected: {server_reply_as_str}")

        if not smtp.has_extn("starttls"):
            raise OpportunisticTlsError("Server does not support STARTTLS with SMTP")

        try:
            code, server_reply_as_bytes = smtp.docmd("STARTTLS")
        except SMTPException as exc:
            raise OpportunisticTlsError(f"Unexpected error while performing the SMTP EHLO handshake: {exc!s}")

        if code != 220:
            server_reply_as_str = server_reply_as_bytes.decode(errors="replace")
            raise OpportunisticTlsError(f"SMTP STARTTLS rejected: {server_reply_as_str}")


class _XmppHelper(_OpportunisticTlsHelper):
    """Perform an XMPP StartTLS negotiation."""

    XMPP_OPEN_STREAM = (
        "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' "
        "xmlns:tls='http://www.ietf.org/rfc/rfc2595.txt' to='{xmpp_to}' xml:lang='en' version='1.0'>"
    )
    XMPP_STARTTLS = b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"

    # The server replies with its own stream header, followed by either its features or an error
    _STREAM_ERROR = b"<stream:error"
    _END_OF_STREAM_REPLY_REGEX = re.compile(
        rb"</([\w.-]+:)?features\s*>|<([\w.-]+:)?features[^<>]*/>|</stream:error\s*>|</stream:stream\s*>"
    )

    def __init__(self, xmpp_to: str) -> None:
        self._xmpp_to = xmpp_to

    def prepare_socket_for_tls_handshake(self, sock: socket.socket) -> None:
        # Open an XMPP stream
        sock.send(self.XMPP_OPEN_STREAM.format(xmpp_to=self._xmpp_to).encode("utf-8"))

        # Get all the server features before initiating startTLS, and check for an error
        server_resp = _receive_until(sock, lambda reply: bool(self._END_OF_STREAM_REPLY_REGEX.search(reply)))
        if self._STREAM_ERROR in server_resp:
            raise OpportunisticTlsError("Error opening XMPP stream, try --xmpp_to")

        # Send a STARTTLS message
        sock.send(self.XMPP_STARTTLS)
        xmpp_resp = sock.recv(2048)

        if b"host-unknown" in xmpp_resp:
            raise OpportunisticTlsError("Error opening XMPP stream: server returned host-unknown error, try --xmpp_to")

        if b"proceed" not in xmpp_resp:
            raise OpportunisticTlsError("XMPP STARTTLS not supported")


class _XmppServerHelper(_XmppHelper):
    XMPP_OPEN_STREAM = (
        "<stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' "
        "xmlns:tls='http://www.ietf.org/rfc/rfc2595.txt' to='{xmpp_to}' xml:lang='en' version='1.0'>"
    )


class _LdapHelper(_OpportunisticTlsHelper):
    """Performs an LDAP StartTLS negotiation."""

    START_TLS_CMD = b"0\x1d\x02\x01\x01w\x18\x80\x161.3.6.1.4.1.1466.20037"
    START_TLS_OK = b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04"
    START_TLS_OK2 = b"Start TLS request accepted"
    START_TLS_OK_APACHEDS = (
        b"\x30\x26\x02\x01\x01\x78\x21\x0a\x01\x00\x04\x00\x04\x00\x8a\x16\x31\x2e\x33\x2e\x36"
        b"\x2e\x31\x2e\x34\x2e\x31\x2e\x31\x34\x36\x36\x2e\x32\x30\x30\x33\x37\x8b\x00"
    )

    def prepare_socket_for_tls_handshake(self, sock: socket.socket) -> None:
        sock.send(self.START_TLS_CMD)
        data = sock.recv(2048)
        if self.START_TLS_OK not in data and self.START_TLS_OK_APACHEDS not in data and self.START_TLS_OK2 not in data:
            raise OpportunisticTlsError(f"LDAP AUTH TLS was rejected; returned: {data!r}")


class _RdpHelper(_OpportunisticTlsHelper):
    """Perform an RDP StartTLS negotiation."""

    ERR_NO_STARTTLS = "RDP AUTH TLS was rejected"

    START_TLS_CMD = b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00"
    START_TLS_OK = b"Start TLS request accepted."

    def prepare_socket_for_tls_handshake(self, sock: socket.socket) -> None:
        sock.send(self.START_TLS_CMD)
        data = sock.recv(4)
        if not data or len(data) != 4 or data[:2] != b"\x03\x00":
            raise OpportunisticTlsError(self.ERR_NO_STARTTLS)
        packet_len = struct.unpack(">H", data[2:])[0] - 4
        data = sock.recv(packet_len)

        if not data or len(data) != packet_len:
            raise OpportunisticTlsError(self.ERR_NO_STARTTLS)


class _GenericOpportunisticTlsHelper(_OpportunisticTlsHelper, ABC):
    # To be defined in subclasses
    ERR_NO_STARTTLS: ClassVar[str]  # Error to display to the user when StartTLS failed

    START_TLS_CMD: ClassVar[bytes]  # How to initiate StartTLS with the server
    START_TLS_OK: ClassVar[bytes]  # What is returned by the server when StartTLS was successful

    SHOULD_WAIT_FOR_SERVER_BANNER = True

    def _receive_reply(self, sock: socket.socket) -> bytes:
        return sock.recv(2048)

    def prepare_socket_for_tls_handshake(self, sock: socket.socket) -> None:
        # Grab the banner
        if self.SHOULD_WAIT_FOR_SERVER_BANNER:
            self._receive_reply(sock)

        # Send Start TLS
        sock.send(self.START_TLS_CMD)
        if self.START_TLS_OK not in self._receive_reply(sock):
            if self.CLOSE_PROTOCOL_SESSION_CMD is not None:
                # Best effort to cleanly close the connection
                with suppress(OSError):
                    sock.settimeout(_CLOSE_PROTOCOL_SESSION_TIMEOUT)
                    sock.send(self.CLOSE_PROTOCOL_SESSION_CMD)
                    sock.recv(2048)
            raise OpportunisticTlsError(self.ERR_NO_STARTTLS)


class _ImapHelper(_GenericOpportunisticTlsHelper):
    ERR_NO_STARTTLS = "IMAP START TLS was rejected"

    START_TLS_CMD = b". STARTTLS\r\n"
    START_TLS_OK = b". OK"

    CLOSE_PROTOCOL_SESSION_CMD = b". LOGOUT\r\n"


class _Pop3Helper(_GenericOpportunisticTlsHelper):
    ERR_NO_STARTTLS = "POP START TLS was rejected"

    START_TLS_CMD = b"STLS\r\n"
    START_TLS_OK = b"+OK"

    CLOSE_PROTOCOL_SESSION_CMD = b"QUIT\r\n"


class _FtpHelper(_GenericOpportunisticTlsHelper):
    ERR_NO_STARTTLS = "FTP AUTH TLS was rejected"

    START_TLS_CMD = b"AUTH TLS\r\n"
    START_TLS_OK = b"234"

    CLOSE_PROTOCOL_SESSION_CMD = b"QUIT\r\n"

    def _receive_reply(self, sock: socket.socket) -> bytes:
        return _receive_until(sock, self._is_reply_complete)

    @staticmethod
    def _is_reply_complete(reply: bytes) -> bool:
        if re.match(rb"\d{3}-", reply):
            # Multi-line reply, such as a welcome message: it starts with "220-" and its last line starts with "220 "
            # https://www.rfc-editor.org/rfc/rfc959#section-4.2
            return bool(re.search(rb"^" + reply[:3] + rb"([ \r].*)?\n", reply, flags=re.MULTILINE))
        return b"\n" in reply


class _PostgresHelper(_GenericOpportunisticTlsHelper):
    ERR_NO_STARTTLS = "Postgres AUTH TLS was rejected"

    START_TLS_CMD = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"
    START_TLS_OK = b"S"
    SHOULD_WAIT_FOR_SERVER_BANNER = False


_START_TLS_HELPER_CLASSES = {
    ProtocolWithOpportunisticTlsEnum.SMTP: _SmtpHelper,
    ProtocolWithOpportunisticTlsEnum.XMPP: _XmppHelper,
    ProtocolWithOpportunisticTlsEnum.XMPP_SERVER: _XmppServerHelper,
    ProtocolWithOpportunisticTlsEnum.POP3: _Pop3Helper,
    ProtocolWithOpportunisticTlsEnum.IMAP: _ImapHelper,
    ProtocolWithOpportunisticTlsEnum.FTP: _FtpHelper,
    ProtocolWithOpportunisticTlsEnum.LDAP: _LdapHelper,
    ProtocolWithOpportunisticTlsEnum.RDP: _RdpHelper,
    ProtocolWithOpportunisticTlsEnum.POSTGRES: _PostgresHelper,
}


def get_opportunistic_tls_helper(
    protocol: ProtocolWithOpportunisticTlsEnum, xmpp_to_hostname: str | None, smtp_ehlo_hostname: str | None
) -> _OpportunisticTlsHelper:
    helper_cls = _START_TLS_HELPER_CLASSES[protocol]
    if protocol in [ProtocolWithOpportunisticTlsEnum.XMPP, ProtocolWithOpportunisticTlsEnum.XMPP_SERVER]:
        if xmpp_to_hostname is None:
            raise ValueError("Received None for xmpp_to_hostname")
        opportunistic_tls_helper = helper_cls(xmpp_to=xmpp_to_hostname)
    elif protocol == ProtocolWithOpportunisticTlsEnum.SMTP:
        opportunistic_tls_helper = helper_cls(smtp_ehlo_hostname=smtp_ehlo_hostname)
    else:
        opportunistic_tls_helper = helper_cls()

    return opportunistic_tls_helper
