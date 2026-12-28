from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from sslyze.plugins.certificate_info._cert_chain_analyzer import CertificateDeploymentAnalyzer
from sslyze.plugins.certificate_info.implementation import CertificateInfoImplementation, CertificateInfoScanResult
from sslyze.plugins.certificate_info.json_output import CertificateInfoScanResultAsJson
from sslyze.plugins.certificate_info.trust_stores.trust_store import TrustStore
from sslyze.plugins.certificate_info.trust_stores.trust_store_repository import TrustStoresRepository
from sslyze.tls_config_checker.tls_config_checker import (
    TlsConfiguration,
    TlsConfigurationEnum,
    _check_certificates,
)

# The cryptography module refuses to generate invalid certificates, so the tests generate a valid certificate and then
# patch its DER encoding. Each patch is a tuple of (bytes to replace, new bytes), with the same length so that the rest of
# the certificate can still be parsed
_EC_PUBLIC_KEY_OID = bytes.fromhex("06072a8648ce3d0201")
_SECP256R1_OID = bytes.fromhex("06082a8648ce3d030107")
_ECDSA_WITH_SHA256_OID = bytes.fromhex("06082a8648ce3d040302")
_COUNTRY_NAME = bytes.fromhex("06035504061302") + b"US"  # The countryName OID and then "US" as a PrintableString

# 1.2.840.10045.2.1 (EC public key) -> 1.2.840.10045.2.9, which does not exist
_UNKNOWN_PUBLIC_KEY_ALGORITHM_PATCH = (_EC_PUBLIC_KEY_OID, _EC_PUBLIC_KEY_OID[:-1] + b"\x09")
# secp256r1 -> prime239v3, which cryptography does not support
_UNSUPPORTED_CURVE_PATCH = (_SECP256R1_OID, _SECP256R1_OID[:-1] + b"\x06")
# ecdsa-with-SHA256 -> an OID that does not exist
_UNKNOWN_SIGNATURE_ALGORITHM_PATCH = (_ECDSA_WITH_SHA256_OID, _ECDSA_WITH_SHA256_OID[:-1] + b"\x7f")
# "US" -> a UTF8String that is not valid UTF-8
_INVALID_SUBJECT_PATCH = (_COUNTRY_NAME, _COUNTRY_NAME.replace(b"\x13\x02US", b"\x0c\x02U\xff"))


def _create_certificate(
    subject_alternative_name: bytes | None = None, der_patch: tuple[bytes, bytes] | None = None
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
    if der_patch is None:
        return certificate

    certificate_as_der = certificate.public_bytes(serialization.Encoding.DER)
    assert der_patch[0] in certificate_as_der
    return x509.load_der_x509_certificate(certificate_as_der.replace(*der_patch))


def _create_ca_and_trusted_leaf_certificate(
    der_patch: tuple[bytes, bytes],
) -> tuple[x509.Certificate, x509.Certificate]:
    """Return a CA certificate and a leaf certificate issued by it, with a valid signature despite the replaced bytes."""
    # Use RSA for the CA because the size of the signature is then always the same
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SSLyze test CA")])
    ca_key_identifier = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key())
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .issuer_name(ca_name)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(ca_key_identifier, critical=False)
    )
    ca_certificate = (
        builder.subject_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_certificate = (
        builder.subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .public_key(ec.generate_private_key(ec.SECP256R1()).public_key())
        .serial_number(x509.random_serial_number())
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    # Replace the bytes and then sign the certificate again
    tbs_bytes = leaf_certificate.tbs_certificate_bytes
    assert der_patch[0] in tbs_bytes
    new_tbs_bytes = tbs_bytes.replace(*der_patch)
    new_signature = ca_key.sign(new_tbs_bytes, padding.PKCS1v15(), hashes.SHA256())
    leaf_certificate_as_der = (
        leaf_certificate.public_bytes(serialization.Encoding.DER)
        .replace(tbs_bytes, new_tbs_bytes)
        .replace(leaf_certificate.signature, new_signature)
    )
    return ca_certificate, x509.load_der_x509_certificate(leaf_certificate_as_der)


def _analyze_certificate_chain(
    certificate_chain: list[x509.Certificate], trust_stores: list[TrustStore] | None = None
) -> CertificateInfoScanResult:
    analyzer = CertificateDeploymentAnalyzer(
        server_certificate_chain_as_pem=[
            cert.public_bytes(serialization.Encoding.PEM).decode("ascii") for cert in certificate_chain
        ],
        server_subject=x509.DNSName("localhost"),
        server_ocsp_response=None,
        trust_stores_for_validation=trust_stores or TrustStoresRepository.get_default().get_all_stores(),
    )
    return CertificateInfoScanResult(
        hostname_used_for_server_name_indication="localhost",
        certificate_deployments=[analyzer.perform()],
        certificate_deployment_with_sni_disabled=None,
    )


class TestInvalidCertificates:
    @pytest.mark.parametrize(
        "der_patch",
        [
            pytest.param(_UNKNOWN_PUBLIC_KEY_ALGORITHM_PATCH, id="unknown public key algorithm"),
            pytest.param(_UNSUPPORTED_CURVE_PATCH, id="unsupported curve"),
            pytest.param(_UNKNOWN_SIGNATURE_ALGORITHM_PATCH, id="unknown signature algorithm"),
            pytest.param(_INVALID_SUBJECT_PATCH, id="invalid subject"),
        ],
    )
    def test_untrusted_leaf_certificate(self, der_patch: tuple[bytes, bytes]):
        # Given a server with an untrusted leaf certificate that cannot be fully parsed by the cryptography module
        certificate = _create_certificate(der_patch=der_patch)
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

    def test_trusted_leaf_certificate(self, tmp_path: Path):
        # Given a server with a leaf certificate that has a public key not supported by the cryptography module
        ca_certificate, leaf_certificate = _create_ca_and_trusted_leaf_certificate(_UNKNOWN_PUBLIC_KEY_ALGORITHM_PATCH)

        # And the certificate was issued by a trusted CA
        ca_path = tmp_path / "ca.pem"
        ca_path.write_bytes(ca_certificate.public_bytes(serialization.Encoding.PEM))
        trust_store = TrustStore(ca_path, "Test CA", "N/A")

        # When analyzing the certificate, the path validation and the checks done on the verified chain (such as 
        #  looking for Symantec CAs) succeed
        scan_result = _analyze_certificate_chain([leaf_certificate], [trust_store])
        cert_deployment = scan_result.certificate_deployments[0]
        assert cert_deployment.verified_certificate_chain
        assert cert_deployment.verified_chain_has_legacy_symantec_anchor is False

        # And the JSON output does not have the public key but still has its algorithm
        result_as_json = CertificateInfoScanResultAsJson.model_validate(scan_result)
        certificate_as_json = result_as_json.certificate_deployments[0].received_certificate_chain[0]
        assert certificate_as_json.public_key is None
        assert certificate_as_json.hpkp_pin is None
        assert certificate_as_json.public_key_algorithm_oid
        assert certificate_as_json.public_key_algorithm_oid.dotted_string == "1.2.840.10045.2.9"

        # And the algorithm is also in the console output
        console_output = CertificateInfoImplementation.cli_connector_cls.result_to_console_output(scan_result)
        assert "Unsupported - OID 1.2.840.10045.2.9" in "\n".join(console_output)

    @pytest.mark.parametrize(
        "subject_alternative_name",
        [
            # DER encoding of a SAN extension with a single name; cryptography raises a different error for each one
            pytest.param(bytes.fromhex("30038201e4"), id="DNS name that is not ASCII"),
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
