import socket

import pytest

from sslyze.connection_helpers.opportunistic_tls_helpers import (
    OpportunisticTlsError,
    ProtocolWithOpportunisticTlsEnum,
    _LdapHelper,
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


class TestLdapStartTls:
    _RESPONSE_NAME = b"\x8a\x161.3.6.1.4.1.1466.20037"

    @staticmethod
    def _negotiate_start_tls(server_reply: bytes) -> None:
        client_sock, server_sock = socket.socketpair()
        with client_sock, server_sock:
            server_sock.sendall(server_reply)
            _LdapHelper().prepare_socket_for_tls_handshake(client_sock)

    @pytest.mark.parametrize(
        "server_reply",
        [
            pytest.param(b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00", id="OpenLDAP"),
            pytest.param(
                b"\x30\x26\x02\x01\x01\x78\x21\x0a\x01\x00\x04\x00\x04\x00" + _RESPONSE_NAME + b"\x8b\x00",
                id="ApacheDS",
            ),
            pytest.param(
                b"\x30\x24\x02\x01\x01\x78\x1f\x0a\x01\x00\x04\x00\x04\x00" + _RESPONSE_NAME,
                id="response name",
            ),
            pytest.param(
                b"\x30\x84\x00\x00\x00\x28\x02\x01\x01\x78\x84\x00\x00\x00\x1f\x0a\x01\x00\x04\x00\x04\x00"
                + _RESPONSE_NAME,
                id="long form lengths",
            ),
            pytest.param(
                b"\x30\x27\x02\x01\x01\x78\x22\x0a\x01\x00\x04\x00\x04\x1bStart TLS request accepted.",
                id="diagnostic message",
            ),
        ],
    )
    def test_accepted(self, server_reply: bytes) -> None:
        # Given an LDAP server that accepts StartTLS, the negotiation succeeds regardless of how the reply is encoded
        self._negotiate_start_tls(server_reply)

    @pytest.mark.parametrize(
        "server_reply",
        [
            pytest.param(b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x02\x04\x00\x04\x00", id="protocolError"),
            pytest.param(
                b"\x30\x84\x00\x00\x00\x10\x02\x01\x01\x78\x84\x00\x00\x00\x07\x0a\x01\x34\x04\x00\x04\x00",
                id="unavailable with long form lengths",
            ),
            pytest.param(b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01", id="truncated"),
            pytest.param(b"HTTP/1.1 400 Bad Request\r\n\r\n", id="not LDAP"),
        ],
    )
    def test_rejected(self, server_reply: bytes) -> None:
        # Given a server that does not accept StartTLS, the right error is returned
        with pytest.raises(OpportunisticTlsError, match="LDAP AUTH TLS was rejected"):
            self._negotiate_start_tls(server_reply)
