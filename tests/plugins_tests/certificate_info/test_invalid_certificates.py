from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from sslyze.plugins.certificate_info._cert_chain_analyzer import CertificateDeploymentAnalyzer
from sslyze.plugins.certificate_info.implementation import CertificateInfoImplementation, CertificateInfoScanResult
from sslyze.plugins.certificate_info.json_output import CertificateInfoScanResultAsJson
from sslyze.plugins.certificate_info.trust_stores.trust_store_repository import TrustStoresRepository
from sslyze.tls_config_checker.tls_config_checker import (
    TlsConfiguration,
    TlsConfigurationEnum,
    _check_certificates,
)

_EC_PUBLIC_KEY_OID = bytes.fromhex("06072a8648ce3d0201")
_SECP256R1_OID = bytes.fromhex("06082a8648ce3d030107")
_ECDSA_WITH_SHA256_OID = bytes.fromhex("06082a8648ce3d040302")
_COUNTRY_NAME = bytes.fromhex("06035504061302") + b"US"


def _create_certificate(
    subject_alternative_name: bytes | None = None, bytes_to_replace: tuple[bytes, bytes] | None = None
) -> x509.Certificate:
    private_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SSLyze test issuer")]))
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
    )
    if subject_alternative_name is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME, subject_alternative_name),
            critical=False,
        )
    certificate = builder.sign(private_key, hashes.SHA256())
    if bytes_to_replace is None:
        return certificate

    certificate_as_der = certificate.public_bytes(serialization.Encoding.DER)
    assert bytes_to_replace[0] in certificate_as_der
    return x509.load_der_x509_certificate(certificate_as_der.replace(*bytes_to_replace))


def _analyze_certificate_chain(certificate_chain: list[x509.Certificate]) -> CertificateInfoScanResult:
    analyzer = CertificateDeploymentAnalyzer(
        server_certificate_chain_as_pem=[
            cert.public_bytes(serialization.Encoding.PEM).decode("ascii") for cert in certificate_chain
        ],
        server_subject=x509.DNSName("localhost"),
        server_ocsp_response=None,
        trust_stores_for_validation=TrustStoresRepository.get_default().get_all_stores(),
    )
    return CertificateInfoScanResult(
        hostname_used_for_server_name_indication="localhost",
        certificate_deployments=[analyzer.perform()],
        certificate_deployment_with_sni_disabled=None,
    )


class TestInvalidCertificates:
    @pytest.mark.parametrize(
        "bytes_to_replace",
        [
            pytest.param((_EC_PUBLIC_KEY_OID, _EC_PUBLIC_KEY_OID[:-1] + b"\x09"), id="unknown public key algorithm"),
            pytest.param((_SECP256R1_OID, _SECP256R1_OID[:-1] + b"\x06"), id="unsupported curve"),
            pytest.param(
                (_ECDSA_WITH_SHA256_OID, _ECDSA_WITH_SHA256_OID[:-1] + b"\x7f"), id="unknown signature algorithm"
            ),
            pytest.param((_COUNTRY_NAME, _COUNTRY_NAME.replace(b"\x13\x02US", b"\x0c\x02U\xff")), id="invalid subject"),
        ],
    )
    def test_leaf_certificate(self, bytes_to_replace: tuple[bytes, bytes]):
        # Given a server with a leaf certificate that cannot be fully parsed by the cryptography module
        certificate = _create_certificate(bytes_to_replace=bytes_to_replace)
        scan_result = _analyze_certificate_chain([certificate])

        # When converting the scan result to JSON, it succeeds
        result_as_json = CertificateInfoScanResultAsJson.model_validate(scan_result).model_dump_json()

        # And the JSON output can be parsed again
        assert CertificateInfoScanResultAsJson.model_validate_json(result_as_json)

        # And the scan result can be converted to console output
        assert CertificateInfoImplementation.cli_connector_cls.result_to_console_output(scan_result)

        # And checking the certificate against a TLS config succeeds
        tls_config = TlsConfiguration.get(TlsConfigurationEnum.INTERMEDIATE)
        assert "certificate_path_validation" in _check_certificates(scan_result, tls_config)

    @pytest.mark.parametrize(
        "subject_alternative_name",
        [
            pytest.param(bytes.fromhex("0500"), id="not a sequence"),
            pytest.param(bytes.fromhex("30038201e4"), id="DNS name that is not ASCII"),
            pytest.param(bytes.fromhex("30058703010203"), id="IP address with 3 bytes"),
            pytest.param(bytes.fromhex("3004a5023000"), id="name type that is not supported"),
        ],
    )
    def test_malformed_subject_alternative_name(self, subject_alternative_name: bytes):
        # Given a server that sends an additional certificate that has a malformed extension
        scan_result = _analyze_certificate_chain(
            [_create_certificate(), _create_certificate(subject_alternative_name=subject_alternative_name)]
        )

        # When converting the scan result to JSON, it succeeds
        result_as_json = CertificateInfoScanResultAsJson.model_validate(scan_result).model_dump_json()

        # And the malformed extension was ignored
        parsed_result = CertificateInfoScanResultAsJson.model_validate_json(result_as_json)
        malformed_certificate = parsed_result.certificate_deployments[0].received_certificate_chain[1]
        assert malformed_certificate.subject_alternative_name.dns_names == []
        assert malformed_certificate.subject_alternative_name.ip_addresses == []

        # And the scan result can be converted to console output
        assert CertificateInfoImplementation.cli_connector_cls.result_to_console_output(scan_result)
