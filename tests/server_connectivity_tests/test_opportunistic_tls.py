import socket

import pytest

from sslyze.connection_helpers.opportunistic_tls_helpers import (
    OpportunisticTlsError,
    ProtocolWithOpportunisticTlsEnum,
    _RdpHelper,
)
from sslyze.errors import ServerRejectedOpportunisticTlsNegotiation
from sslyze.json.json_output import _ServerTlsProbingResultAsJson
from sslyze.server_connectivity import check_connectivity_to_server
from sslyze.server_setting import ServerNetworkConfiguration, ServerNetworkLocation
from tests.opportunistic_tls_servers import SmtpServer


class TestOpportunisticTls:
    @pytest.mark.parametrize(
        "hostname, port, protocol",
        [
            ("smtp.gmail.com", 587, ProtocolWithOpportunisticTlsEnum.SMTP),
            ("imap.comcast.net", 143, ProtocolWithOpportunisticTlsEnum.IMAP),
            ("pop.comcast.net", 110, ProtocolWithOpportunisticTlsEnum.POP3),
            ("ldap.uchicago.edu", 389, ProtocolWithOpportunisticTlsEnum.LDAP),
            ("jabber.org", 5222, ProtocolWithOpportunisticTlsEnum.XMPP_SERVER),
            # Some Heroku Postgres instance I created
            # TODO(AD): Heroku no longer offers free instances; need to find a new Postgres test server
            # ("ec2-54-217-15-9.eu-west-1.compute.amazonaws.com", 5432, ProtocolWithOpportunisticTlsEnum.POSTGRES),
        ],
    )
    def test(self, hostname, port, protocol):
        # Given some server using a non-HTTP protocol with Opportunistic TLS
        server_location = ServerNetworkLocation(hostname, port)
        network_configuration = ServerNetworkConfiguration(
            tls_server_name_indication=hostname, tls_opportunistic_encryption=protocol
        )

        # When testing connectivity against it
        tls_probing_result = check_connectivity_to_server(
            server_location=server_location,
            network_configuration=network_configuration,
        )

        # It succeeds
        assert tls_probing_result
        assert tls_probing_result.client_auth_requirement
        assert tls_probing_result.highest_tls_version_supported
        assert tls_probing_result.cipher_suite_supported

        # And the result can be converted to JSON
        tls_probing_result_as_json = _ServerTlsProbingResultAsJson.model_validate(tls_probing_result)
        assert tls_probing_result_as_json.model_dump_json()

    def test_xmpp_but_server_rejected_opportunistic_tls(self):
        # Given an XMPP server
        hostname = "jabber.org"
        server_location = ServerNetworkLocation(hostname=hostname, port=5222)
        network_configuration = ServerNetworkConfiguration(
            # But we provide a wrong XMPP setting
            xmpp_to_hostname="lol.lol",
            tls_server_name_indication=hostname,
            tls_opportunistic_encryption=ProtocolWithOpportunisticTlsEnum.XMPP,
        )

        # When testing connectivity, it fails with the right error
        with pytest.raises(ServerRejectedOpportunisticTlsNegotiation):
            check_connectivity_to_server(
                server_location=server_location,
                network_configuration=network_configuration,
            )

    @pytest.mark.parametrize("command", ["GREETING", "EHLO", "STARTTLS"])
    def test_smtp_but_server_reply_is_not_utf8(self, command):
        # Given an SMTP server that rejects one of the commands, with a message that is not encoded in UTF-8
        with SmtpServer(replies={command: "421 Bitte sp\xe4ter versuchen\r\n".encode("latin-1")}) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, ip_address=server.ip_address, port=server.port
            )
            network_configuration = ServerNetworkConfiguration(
                tls_server_name_indication=server.hostname,
                tls_opportunistic_encryption=ProtocolWithOpportunisticTlsEnum.SMTP,
            )

            # When testing connectivity, it fails with the right error
            with pytest.raises(ServerRejectedOpportunisticTlsNegotiation, match="Bitte sp\ufffdter versuchen"):
                check_connectivity_to_server(
                    server_location=server_location,
                    network_configuration=network_configuration,
                )


class TestRdpStartTls:
    @staticmethod
    def _negotiate_start_tls(server_reply: bytes) -> None:
        client_sock, server_sock = socket.socketpair()
        with client_sock, server_sock:
            server_sock.sendall(server_reply)
            _RdpHelper().prepare_socket_for_tls_handshake(client_sock)

    @pytest.mark.parametrize("selected_protocol", [0x01, 0x02], ids=["PROTOCOL_SSL", "PROTOCOL_HYBRID"])
    def test_accepted(self, selected_protocol: int) -> None:
        # Given an RDP server that selects a security protocol that uses TLS, the negotiation succeeds
        self._negotiate_start_tls(
            b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x01\x08\x00" + selected_protocol.to_bytes(4, "little")
        )

    @pytest.mark.parametrize("split_at", [2, 4, 11, 18])
    def test_accepted_when_reply_arrives_in_two_parts(self, split_at: int) -> None:
        # Given an RDP server whose reply is received in more than one part
        server_reply = b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x01\x08\x00\x01\x00\x00\x00"
        parts = [server_reply[:split_at], server_reply[split_at:]]

        class _SocketThatReturnsOnePartAtATime:
            def send(self, data: bytes) -> int:
                return len(data)

            def recv(self, size: int) -> bytes:
                part = parts.pop(0) if parts else b""
                if len(part) > size:
                    parts.insert(0, part[size:])
                return part[:size]

        # When negotiating TLS, the whole reply is read and the negotiation succeeds
        _RdpHelper().prepare_socket_for_tls_handshake(_SocketThatReturnsOnePartAtATime())  # type: ignore
        assert not parts

    def test_rejected_when_connection_is_closed_early(self) -> None:
        # Given an RDP server that closes the connection in the middle of its reply
        client_sock, server_sock = socket.socketpair()
        with client_sock, server_sock:
            server_sock.sendall(b"\x03\x00\x00\x13\x0e\xd0\x00")
            server_sock.shutdown(socket.SHUT_WR)

            # When negotiating TLS, the right error is returned
            with pytest.raises(OpportunisticTlsError, match="RDP AUTH TLS was rejected"):
                _RdpHelper().prepare_socket_for_tls_handshake(client_sock)

    @pytest.mark.parametrize(
        "server_reply, expected_error",
        [
            pytest.param(
                b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x01\x08\x00\x00\x00\x00\x00",
                "the server selected Standard RDP Security",
                id="PROTOCOL_RDP",
            ),
            pytest.param(
                b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x03\x00\x08\x00\x02\x00\x00\x00",
                "the server returned failure code 2",
                id="SSL_NOT_ALLOWED_BY_SERVER",
            ),
            pytest.param(
                b"\x03\x00\x00\x0b\x06\xd0\x00\x00\x12\x34\x00",
                "the server does not support security negotiation",
                id="no negotiation data",
            ),
        ],
    )
    def test_rejected(self, server_reply: bytes, expected_error: str) -> None:
        # Given an RDP server that will not use TLS, the right error is returned
        with pytest.raises(OpportunisticTlsError, match=f"RDP AUTH TLS was rejected: {expected_error}"):
            self._negotiate_start_tls(server_reply)
