import ssl
import time

import pytest

from sslyze.errors import ServerRejectedOpportunisticTlsNegotiation
from sslyze.server_connectivity import check_connectivity_to_server
from sslyze.server_setting import ServerNetworkConfiguration, ServerNetworkLocation
from tests.opportunistic_tls_servers import FtpServer, ImapServer, OpportunisticTlsServer, Pop3Server, SmtpServer


def _check_connectivity(server: OpportunisticTlsServer) -> None:
    check_connectivity_to_server(
        server_location=ServerNetworkLocation(hostname=server.hostname, ip_address=server.ip_address, port=server.port),
        network_configuration=ServerNetworkConfiguration(
            tls_server_name_indication=server.hostname, tls_opportunistic_encryption=server.PROTOCOL
        ),
    )


class TestCloseProtocolSession:
    """SMTP has additional logic and is tested in TestSmtpQuit."""

    @pytest.mark.parametrize("server_cls", [ImapServer, Pop3Server, FtpServer])
    def test_close_command_sent_over_tls(self, server_cls: type[OpportunisticTlsServer]) -> None:
        # Given a server that supports opportunistic TLS
        with server_cls() as server:
            # When completing a TLS handshake with it to check connectivity, it succeeds
            _check_connectivity(server)

        # And the right command was sent within the TLS channel to cleanly close the connection
        assert server.CLOSE_SESSION_COMMAND in server.commands_received_over_tls
        assert server.CLOSE_SESSION_COMMAND not in server.commands_received_in_plaintext

    @pytest.mark.parametrize("server_cls", [ImapServer, Pop3Server, FtpServer])
    def test_close_command_sent_in_plaintext_when_starttls_fails(
        self, server_cls: type[OpportunisticTlsServer]
    ) -> None:
        # Given a server that rejects the upgrade to TLS
        server = server_cls(replies={server_cls.START_TLS_COMMAND: b"Rejected\r\n"})

        # When connecting to it, the right error is reported
        with server, pytest.raises(ServerRejectedOpportunisticTlsNegotiation, match="was rejected"):
            _check_connectivity(server)

        # And the right command was sent to cleanly close the connection
        assert server.commands_received_in_plaintext == [server.START_TLS_COMMAND, server.CLOSE_SESSION_COMMAND]


class TestSmtpQuit:
    """Tests for https://github.com/nabla-c0d3/sslyze/issues/720 - SMTP has additional logic."""

    @pytest.mark.parametrize(
        "tls_version",
        [
            ssl.TLSVersion.TLSv1_2,
            # TLS 1.3 is different: the client's last handshake message is only sent along with the QUIT
            ssl.TLSVersion.TLSv1_3,
        ],
    )
    def test_quit_sent_over_tls(self, tls_version: ssl.TLSVersion) -> None:
        # Given an SMTP server that supports STARTTLS
        with SmtpServer(tls_version=tls_version) as server:
            # When completing a TLS handshake with it to check connectivity, it succeeds
            _check_connectivity(server)

        # And an SMTP QUIT was sent within the TLS channel to cleanly close the connection
        assert "QUIT" in server.commands_received_over_tls
        assert "QUIT" not in server.commands_received_in_plaintext

    @pytest.mark.parametrize(
        "replies, expected_error",
        [
            ({"GREETING": b"554 5.3.2 No SMTP service here\r\n"}, "220 service ready"),
            ({"EHLO": b"550 5.7.1 Rejected\r\n"}, "SMTP EHLO was rejected"),
            ({"EHLO": b"250-localhost\r\n250 8BITMIME\r\n"}, "does not support STARTTLS"),
            ({"STARTTLS": b"454 4.7.0 TLS not available\r\n"}, "SMTP STARTTLS rejected"),
            # The original error is reported even if the server does not reply to QUIT
            ({"STARTTLS": b"454 4.7.0 TLS not available\r\n", "QUIT": b""}, "SMTP STARTTLS rejected"),
        ],
    )
    def test_quit_sent_in_plaintext_when_starttls_fails(self, replies: dict[str, bytes], expected_error: str) -> None:
        # Given an SMTP server for which the STARTTLS negotiation fails
        server = SmtpServer(replies=replies)

        # When connecting to it, the right error is reported
        with server, pytest.raises(ServerRejectedOpportunisticTlsNegotiation) as exc_info:
            _check_connectivity(server)
        assert expected_error in exc_info.value.error_message

        # And QUIT was sent
        assert server.commands_received_in_plaintext.count("QUIT") == 1

    def test_server_does_not_reply_to_quit_over_tls(self) -> None:
        # Given an SMTP server that ignores QUIT
        with SmtpServer(replies={"QUIT": b""}) as server:
            # When completing a TLS handshake with it to check connectivity, it succeeds
            start_time = time.monotonic()
            _check_connectivity(server)
            duration = time.monotonic() - start_time

        # And QUIT was sent
        assert "QUIT" in server.commands_received_over_tls

        # And SSLyze did not wait for the whole network timeout (5 seconds by default)
        assert duration < 4

    def test_server_closes_connection_after_handshake(self) -> None:
        # Given an SMTP server that closes the connection right after the handshake
        with SmtpServer(should_close_after_handshake=True) as server:
            # When connecting to it to check connectivity, it still succeeds
            _check_connectivity(server)
