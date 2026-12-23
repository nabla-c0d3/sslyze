from dataclasses import dataclass
from hashlib import sha256
from typing import cast

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.types import CertificatePublicKeyTypes
from cryptography.hazmat.primitives.hashes import HashAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509 import (
    Certificate,
    DNSName,
    DuplicateExtension,
    ExtensionNotFound,
    ExtensionOID,
    IPAddress,
    Name,
    NameOID,
    SubjectAlternativeName,
    UnsupportedGeneralNameType,
)


@dataclass(frozen=True)
class SubjectAlternativeNameExtension:
    dns_names: list[str]
    ip_addresses: list[str]


def parse_subject_alternative_name_extension(certificate: Certificate) -> SubjectAlternativeNameExtension:
    try:
        san_ext = certificate.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_ext_value = cast(SubjectAlternativeName, san_ext.value)
    except ExtensionNotFound:
        return SubjectAlternativeNameExtension(dns_names=[], ip_addresses=[])
    except DuplicateExtension:
        # Fix for https://github.com/nabla-c0d3/sslyze/issues/420
        # Not sure how browsers behave in this case but having a duplicate extension makes the certificate invalid
        # so we just return no SANs (likely to make hostname validation fail, which is fine)
        return SubjectAlternativeNameExtension(dns_names=[], ip_addresses=[])
    except (ValueError, UnsupportedGeneralNameType):
        # Cryptography could not parse one of the certificate's extensions; the certificate is invalid here too
        return SubjectAlternativeNameExtension(dns_names=[], ip_addresses=[])

    dns_names = []
    ip_addresses = []
    for san_value in san_ext_value:
        if isinstance(san_value, IPAddress):
            ip_addresses.append(str(san_value.value))
        elif isinstance(san_value, DNSName):
            dns_names.append(san_value.value)
        else:
            pass

    return SubjectAlternativeNameExtension(dns_names=dns_names, ip_addresses=ip_addresses)


def get_common_names(name_field: Name) -> list[str]:
    return [cn.value for cn in name_field.get_attributes_for_oid(NameOID.COMMON_NAME)]  # type: ignore


def get_public_key(certificate: Certificate) -> CertificatePublicKeyTypes | None:
    """Return None if cryptography does not support the public key (unknown algorithm or curve) or could not parse it."""
    try:
        return certificate.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return None


def get_signature_hash_algorithm(certificate: Certificate) -> HashAlgorithm | None:
    """Return None if cryptography does not support the signature's algorithm, or if it does not use a separate hash."""
    try:
        return certificate.signature_hash_algorithm
    except (UnsupportedAlgorithm, ValueError):
        return None


def get_public_key_sha256(certificate: Certificate) -> bytes:
    pub_bytes = certificate.public_key().public_bytes(encoding=Encoding.DER, format=PublicFormat.SubjectPublicKeyInfo)
    digest = sha256(pub_bytes).digest()
    return digest
