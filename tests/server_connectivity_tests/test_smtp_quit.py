import socket
import threading

import pytest

from sslyze.connection_helpers.opportunistic_tls_helpers import OpportunisticTlsError, _SmtpHelper


def _run_fake_smtp_server(server_sock: socket.socket, replies: list[bytes], received: list[bytes]) -> None:
    server_sock.settimeout(5)
    with server_sock:
        server_sock.sendall(b"220 fake.example ESMTP\r\n")
        for reply in replies:
            received.append(server_sock.recv(1024))
            server_sock.sendall(reply)
        # Whatever the client sends once the negotiation has failed
        try:
            received.append(server_sock.recv(1024))
        except OSError:
            pass


class TestSmtpHelperQuit:
    @pytest.mark.parametrize(
        "replies",
        [
            [b"250 fake.example\r\n"],  # EHLO accepted, but no STARTTLS extension
            [b"250-fake.example\r\n250 STARTTLS\r\n", b"454 TLS not available\r\n"],  # STARTTLS rejected
            [b"550 go away\r\n"],  # EHLO rejected
        ],
    )
    def test_quit_is_sent_when_negotiation_fails(self, replies):
        # Given an SMTP server that refuses the STARTTLS upgrade
        client_sock, server_sock = socket.socketpair()
        client_sock.settimeout(5)
        received: list[bytes] = []
        server_thread = threading.Thread(target=_run_fake_smtp_server, args=(server_sock, replies, received))
        server_thread.start()

        # When trying to prepare the socket for the TLS handshake
        with client_sock, pytest.raises(OpportunisticTlsError):
            _SmtpHelper(smtp_ehlo_hostname="sslyze.example").prepare_socket_for_tls_handshake(client_sock)
        server_thread.join(timeout=10)

        # Then the client ended the SMTP session with a QUIT
        assert received[-1] == b"QUIT\r\n"
