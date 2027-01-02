import time

import pytest

from sslyze.connection_helpers.opportunistic_tls_helpers import ProtocolWithOpportunisticTlsEnum
from sslyze.errors import ServerRejectedOpportunisticTlsNegotiation
from sslyze.json.json_output import _ServerTlsProbingResultAsJson
from sslyze.server_connectivity import check_connectivity_to_server
from sslyze.server_setting import ServerNetworkConfiguration, ServerNetworkLocation
from tests.opportunistic_tls_servers import FtpServer, OpportunisticTlsServer, SmtpServer, XmppServer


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

    @pytest.mark.parametrize(
        "server_cls, replies",
        [
            # One line at a time
            (FtpServer, {"GREETING": [b"220-Welcome\r\n", b"220-234 users connected\r\n", b"220 Ready\r\n"]}),
            # Lines in the middle of the reply do not need to start with the reply code
            (FtpServer, {"GREETING": [b"220-Welcome\r\n Authorized use only\r\n", b"421 \r\n220 Ready\r\n"]}),
            # In the middle of a line
            (FtpServer, {"GREETING": [b"22", b"0-Welcome\r\n220", b" Ready\r", b"\n"]}),
            # Too long to be received all at once
            (FtpServer, {"GREETING": b"220-Authorized use only\r\n" * 400 + b"220 Ready\r\n"}),
            # Stream header, then the features
            (
                XmppServer,
                {
                    "OPEN STREAM": [
                        b"<?xml version='1.0'?>",
                        b"<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' id='1'>",
                        b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>",
                        b"<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/></stream:features>",
                    ],
                },
            ),
        ],
    )
    def test_server_sends_reply_in_several_parts(
        self, server_cls: type[OpportunisticTlsServer], replies: dict[str, bytes | list[bytes]]
    ):
        # Given a server that supports opportunistic TLS but whose reply cannot be received all at once
        with server_cls(replies=replies) as server:
            network_configuration = ServerNetworkConfiguration(
                tls_server_name_indication=server.hostname, tls_opportunistic_encryption=server.PROTOCOL
            )

            # When testing connectivity, it succeeds
            tls_probing_result = check_connectivity_to_server(
                server_location=ServerNetworkLocation(
                    hostname=server.hostname, ip_address=server.ip_address, port=server.port
                ),
                network_configuration=network_configuration,
            )
            assert tls_probing_result

        # And SSLyze waited for the end of the reply before sending the next command
        assert server.START_TLS_COMMAND in server.commands_received_in_plaintext

    def test_ftp_but_server_banner_has_no_last_line(self):
        # Given an FTP server that never sends the last line of its multi-line banner
        with FtpServer(replies={"GREETING": b"220-Welcome\r\n220-Authorized use only\r\n"}) as server:
            network_configuration = ServerNetworkConfiguration(
                tls_server_name_indication=server.hostname,
                tls_opportunistic_encryption=server.PROTOCOL,
                network_timeout=1,
            )

            # When testing connectivity, SSLyze stops waiting for the last line and it succeeds
            tls_probing_result = check_connectivity_to_server(
                server_location=ServerNetworkLocation(
                    hostname=server.hostname, ip_address=server.ip_address, port=server.port
                ),
                network_configuration=network_configuration,
            )
            assert tls_probing_result

    def test_ftp_but_server_banner_never_ends(self):
        # Given an FTP server that keeps sending its multi-line banner, each part before the network timeout
        with FtpServer(replies={"GREETING": [b"220-Welcome\r\n"] * 100}) as server:
            network_configuration = ServerNetworkConfiguration(
                tls_server_name_indication=server.hostname,
                tls_opportunistic_encryption=server.PROTOCOL,
                network_timeout=1,
            )

            # When testing connectivity, SSLyze gives up instead of reading the banner for as long as it is sent
            start_time = time.monotonic()
            with pytest.raises(ServerRejectedOpportunisticTlsNegotiation):
                check_connectivity_to_server(
                    server_location=ServerNetworkLocation(
                        hostname=server.hostname, ip_address=server.ip_address, port=server.port
                    ),
                    network_configuration=network_configuration,
                )
            assert time.monotonic() - start_time < 5

    def test_xmpp_but_server_sends_stream_error_after_header(self):
        # Given an XMPP server that rejects the hostname, and sends the error separately from the stream header
        replies = {
            "OPEN STREAM": [
                b"<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' id='1'>",
                b"<stream:error><host-unknown xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>",
                b"</stream:stream>",
            ]
        }
        with XmppServer(replies=replies) as server:
            network_configuration = ServerNetworkConfiguration(
                tls_server_name_indication=server.hostname, tls_opportunistic_encryption=server.PROTOCOL
            )

            # When testing connectivity, it fails with the right error
            with pytest.raises(ServerRejectedOpportunisticTlsNegotiation, match="try --xmpp_to"):
                check_connectivity_to_server(
                    server_location=ServerNetworkLocation(
                        hostname=server.hostname, ip_address=server.ip_address, port=server.port
                    ),
                    network_configuration=network_configuration,
                )

        # And SSLyze did not try to initiate StartTLS
        assert server.START_TLS_COMMAND not in server.commands_received_in_plaintext
