import datetime
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.ocsp import OCSPResponseStatus
from cryptography.x509.oid import NameOID

from sslyze.plugins.certificate_info.implementation import CertificateInfoExtraArgument, CertificateInfoImplementation
from sslyze.server_setting import ServerNetworkConfiguration, ServerNetworkLocation
from tests.connectivity_utils import check_connectivity_to_server_and_return_info
from tests.markers import can_only_run_on_linux_64
from tests.openssl_server import ClientAuthConfigEnum, LegacyOpenSslServer, ModernOpenSslServer
from tests.python_tls_server import PythonTlsServer
from tests.server_connectivity_tests.test_direct_connection import is_ipv6_available


def _write_self_signed_certificate(tmp_path: Path, subject: x509.Name, san_names: list[str]) -> tuple[Path, Path]:
    """Generate a self-signed certificate with the given subject and SANs; return the paths to the PEM cert and key."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        # With an empty subject, the SAN extension must be marked as critical (RFC 5280, section 4.1.2.6)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in san_names]), critical=True)
        .sign(private_key, hashes.SHA256())
    )

    certificate_path = tmp_path / "server_cert.pem"
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path = tmp_path / "server_key.pem"
    key_path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return certificate_path, key_path


class TestCertificateInfoPlugin:
    def test_ca_file_bad_file(self):
        # Given a server to scan
        server_location = ServerNetworkLocation("www.hotmail.com", 443)
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # When trying to enable a custom CA file but the path is wrong, it fails
        with pytest.raises(ValueError):
            CertificateInfoImplementation.scan_server(
                server_info, CertificateInfoExtraArgument(custom_ca_file=Path("doesntexist"))
            )

    def test_ca_file(self):
        # Given a server to scan
        server_location = ServerNetworkLocation("www.hotmail.com", 443)
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # And a valid path to a custom CA file
        ca_file_path = Path(__file__).parent / "certificates" / "wildcard-self-signed.pem"

        # When running the scan with the custom CA file enabled
        plugin_result = CertificateInfoImplementation.scan_server(
            server_info, CertificateInfoExtraArgument(custom_ca_file=ca_file_path)
        )

        # It succeeds
        assert len(plugin_result.certificate_deployments[0].path_validation_results) >= 6
        for path_validation_result in plugin_result.certificate_deployments[0].path_validation_results:
            if path_validation_result.trust_store.path == ca_file_path:
                assert not path_validation_result.was_validation_successful
                assert path_validation_result.validation_error
            else:
                assert path_validation_result.was_validation_successful
                assert not path_validation_result.validation_error

    def test_valid_chain_with_ocsp_stapling(self):
        # Given a server to scan that supports OCSP stapling
        server_location = ServerNetworkLocation("www.microsoft.com", 443)
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # When running the scan
        plugin_result = CertificateInfoImplementation.scan_server(server_info)

        # The result contains details about the server's OCSP config
        assert plugin_result.certificate_deployments[0].ocsp_response
        assert plugin_result.certificate_deployments[0].ocsp_response.response_status == OCSPResponseStatus.SUCCESSFUL
        assert plugin_result.certificate_deployments[0].ocsp_response_is_trusted
        assert not plugin_result.certificate_deployments[0].leaf_certificate_has_must_staple_extension

    def test_valid_chain_with_ev_cert(self):
        # Given a server to scan that has an EV certificate
        server_location = ServerNetworkLocation("www.digicert.com", 443)
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # When running the scan
        plugin_result = CertificateInfoImplementation.scan_server(server_info)

        # The result returns that the certificate is EV
        assert plugin_result.certificate_deployments[0].leaf_certificate_is_ev

        # And the result has other details about the certificate chain
        assert len(plugin_result.certificate_deployments[0].received_certificate_chain)
        assert len(plugin_result.certificate_deployments[0].verified_certificate_chain)

        assert len(plugin_result.certificate_deployments[0].path_validation_results) == 5
        for path_validation_result in plugin_result.certificate_deployments[0].path_validation_results:
            assert path_validation_result.was_validation_successful

        assert plugin_result.certificate_deployments[0].received_chain_has_valid_order

    def test_invalid_chain(self):
        # Given a server to scan that has a self-signed certificate
        with PythonTlsServer() as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, port=server.port, ip_address=server.ip_address
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When running the scan
            plugin_result = CertificateInfoImplementation.scan_server(server_info)

        # A verified chain cannot be built
        assert not plugin_result.certificate_deployments[0].verified_certificate_chain
        assert plugin_result.certificate_deployments[0].verified_chain_has_sha1_signature is None

        # And the result has other details about the certificate chain
        assert plugin_result.certificate_deployments[0].ocsp_response is None
        assert len(plugin_result.certificate_deployments[0].received_certificate_chain) == 1

        assert len(plugin_result.certificate_deployments[0].path_validation_results) >= 5
        for path_validation_result in plugin_result.certificate_deployments[0].path_validation_results:
            assert not path_validation_result.was_validation_successful

        assert plugin_result.certificate_deployments[0].leaf_certificate_signed_certificate_timestamps_count == 0

        assert plugin_result.certificate_deployments[0].received_chain_has_valid_order
        assert plugin_result.certificate_deployments[0].received_chain_contains_anchor_certificate is None

    def test_1000_sans_chain(self, tmp_path: Path):
        # Given a server to scan that has a leaf cert with 1000 SANs
        san_names = [f"host-{i}.example.com" for i in range(1000)]
        certificate_path, key_path = _write_self_signed_certificate(
            tmp_path, subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]), san_names=san_names
        )

        with PythonTlsServer(server_certificate_path=certificate_path, server_key_path=key_path) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, port=server.port, ip_address=server.ip_address
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When running the scan, it succeeds
            plugin_result = CertificateInfoImplementation.scan_server(server_info)

        # And the received certificate has all of the SANs
        received_leaf_certificate = plugin_result.certificate_deployments[0].received_certificate_chain[0]
        san_extension = received_leaf_certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        assert len(san_extension.value.get_values_for_type(x509.DNSName)) == 1000

    @pytest.mark.skip("Can no longer build a verified because CA cert expired")
    def test_sha1_chain(self):
        # Given a server to scan that has a SHA1-signed certificate
        server_location = ServerNetworkLocation("sha1-intermediate.badssl.com", 443)
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # When running the scan
        plugin_result = CertificateInfoImplementation.scan_server(server_info)

        # The SHA1 signature is detected
        assert plugin_result.certificate_deployments[0].verified_chain_has_sha1_signature

    def test_certificate_with_no_cn(self, tmp_path: Path):
        # Given a server to scan that has a certificate with no CN
        certificate_path, key_path = _write_self_signed_certificate(
            tmp_path,
            subject=x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SSLyze test")]),
            san_names=["localhost"],
        )

        with PythonTlsServer(server_certificate_path=certificate_path, server_key_path=key_path) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, port=server.port, ip_address=server.ip_address
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When running the scan, it succeeds
            plugin_result = CertificateInfoImplementation.scan_server(server_info)

        assert plugin_result.certificate_deployments[0].received_certificate_chain

    def test_certificate_with_no_subject(self, tmp_path: Path):
        # Given a server to scan that has a certificate with no Subject
        certificate_path, key_path = _write_self_signed_certificate(
            tmp_path, subject=x509.Name([]), san_names=["localhost"]
        )

        with PythonTlsServer(server_certificate_path=certificate_path, server_key_path=key_path) as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, port=server.port, ip_address=server.ip_address
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When running the scan, it succeeds
            plugin_result = CertificateInfoImplementation.scan_server(server_info)

        assert plugin_result.certificate_deployments[0].received_certificate_chain

    def test_certificate_with_scts(self):
        # Given a server to scan that has a certificate with SCTS
        server_location = ServerNetworkLocation("www.apple.com", 443)
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # When running the scan, it succeeds
        plugin_result = CertificateInfoImplementation.scan_server(server_info)

        # And the SCTS were detected
        assert plugin_result.certificate_deployments[0].leaf_certificate_signed_certificate_timestamps_count > 1

    def test_multiple_certificates(self):
        # Given a server to scan that exposes multiple certificates for maximum compatibility
        server_location = ServerNetworkLocation("www.facebook.com", 443)
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # When running the scan, it succeeds
        plugin_result = CertificateInfoImplementation.scan_server(server_info)

        # And multiple certificates were detected
        assert len(plugin_result.certificate_deployments) > 1

    def test_ipv6_server_string(self):
        if not is_ipv6_available():
            pytest.skip("IPv6 not available")

        # Test for https://github.com/nabla-c0d3/sslyze/issues/675
        # Given a server to scan for which SSLyze only received an IPv6 address
        server_location = ServerNetworkLocation("2a00:1450:4007:80d::200e", 443, ip_address="2a00:1450:4007:80d::200e")
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # When running the scan, it succeeds
        plugin_result = CertificateInfoImplementation.scan_server(server_info)
        assert plugin_result.certificate_deployments[0].received_certificate_chain

    @can_only_run_on_linux_64
    def test_succeeds_when_client_auth_failed(self):
        # Given a server that requires client authentication
        with ModernOpenSslServer(client_auth_config=ClientAuthConfigEnum.REQUIRED) as server:
            # And the client does NOT provide a client certificate
            server_location = ServerNetworkLocation(
                hostname=server.hostname, port=server.port, ip_address=server.ip_address
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When running the scan, it succeeds
            plugin_result = CertificateInfoImplementation.scan_server(server_info)
            assert plugin_result.certificate_deployments[0].received_certificate_chain

    def test_includes_non_sni_certificate(self):
        # Given a server to scan that supports SNI but also returns a specific cert when SNI is not used by the client
        server_location = ServerNetworkLocation("www.google.com", 443)
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # When running the scan, it succeeds
        plugin_result = CertificateInfoImplementation.scan_server(server_info)

        # And the SNI-enabled certificate deployments should NOT contain the no-SNI certificate
        for cert_deployment in plugin_result.certificate_deployments:
            leaf_cert = cert_deployment.received_certificate_chain[0]
            assert "No SNI provided" not in leaf_cert.subject.rfc4514_string()

        # And the non-SNI certificate deployment should be separate and contain the Google no-SNI certificate
        assert plugin_result.certificate_deployment_with_sni_disabled is not None
        non_sni_cert = plugin_result.certificate_deployment_with_sni_disabled.received_certificate_chain[0]
        assert "No SNI provided" in non_sni_cert.subject.rfc4514_string()

    def test_server_rejects_non_sni_handshake(self):
        # https://github.com/nabla-c0d3/sslyze/pull/706
        # Given a server to scan that will return a TLS alert "unrecognized name" when receiving a handshake with no SNI
        server_location = ServerNetworkLocation("internet.nl", 443)
        server_info = check_connectivity_to_server_and_return_info(server_location)

        # When running the scan, it succeeds
        plugin_result = CertificateInfoImplementation.scan_server(server_info)

        # And the SNI-enabled certificate deployment has been detected
        assert plugin_result.certificate_deployments

        # And there is no non-SNI certificate deployment
        assert plugin_result.certificate_deployment_with_sni_disabled is None

    @can_only_run_on_linux_64
    def test_server_has_no_certificate(self):
        # Given a server that only uses ANON cipher suites ie. that does not have a certificate
        with LegacyOpenSslServer(openssl_cipher_string="aNULL") as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, port=server.port, ip_address=server.ip_address
            )
            server_info = check_connectivity_to_server_and_return_info(server_location)

            # When running the scan, it succeeds
            plugin_result = CertificateInfoImplementation.scan_server(server_info)

            # And no certificate deployments are returned
            assert len(plugin_result.certificate_deployments) == 0

    # Test for the --certinfo crash in https://github.com/nabla-c0d3/sslyze/issues/732
    def test_sni_sent_has_non_unicode_characters(self):
        # Given a server reachable by supplying an SNI containing non-ASCII characters
        server_hostname = "测试.example"
        with PythonTlsServer() as server:
            server_location = ServerNetworkLocation(
                hostname=server.hostname, port=server.port, ip_address=server.ip_address
            )

            # And SSLyze is configured to send the SNI with the non-ASCII hostname
            network_config = ServerNetworkConfiguration(tls_server_name_indication=server_hostname)
            server_info = check_connectivity_to_server_and_return_info(server_location, network_config)

            # When running the scan, it succeeds
            CertificateInfoImplementation.scan_server(server_info)
