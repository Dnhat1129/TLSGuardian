
from __future__ import annotations

import socket
import ssl

from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    rsa,
    ec,
    ed25519,
    ed448,
)
from cryptography.x509.oid import (
    NameOID,
    ExtendedKeyUsageOID,
    AuthorityInformationAccessOID,
)

from app.services.tls_scanner import (
    TLSScanError,
    normalize_domain,
    resolve_public_ips,
    open_tls_connection,
)


# ==================================================
# 1. COMMON HELPERS
# ==================================================

def get_extension(cert, extension_class):
    """Get an X.509 extension safely."""

    try:
        extension = cert.extensions.get_extension_for_class(
            extension_class
        )
        return extension.value

    except x509.ExtensionNotFound:
        return None


def format_general_name(name):
    """Convert X.509 GeneralName into readable text."""

    if isinstance(name, x509.IPAddress):
        return str(name.value)

    if hasattr(name, "value"):
        return str(name.value)

    return str(name)


def get_name_attributes(name):
    """Return structured attributes of an X.509 name."""

    return [
        {
            "oid": attribute.oid.dotted_string,
            "value": attribute.value,
        }
        for attribute in name
    ]


# ==================================================
# 2. PUBLIC KEY ANALYSIS
# ==================================================

def analyze_public_key(public_key):
    result = {
        "algorithm": "Unknown",
        "key_size": getattr(public_key, "key_size", None),
        "details": {},
    }

    if isinstance(public_key, rsa.RSAPublicKey):
        numbers = public_key.public_numbers()

        result["algorithm"] = "RSA"
        result["details"] = {
            "public_exponent": numbers.e,
            "modulus_bits": public_key.key_size,
        }

    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        result["algorithm"] = "ECDSA"
        result["details"] = {
            "curve": public_key.curve.name,
            "key_size": public_key.key_size,
        }

    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        result["algorithm"] = "Ed25519"

    elif isinstance(public_key, ed448.Ed448PublicKey):
        result["algorithm"] = "Ed448"

    return result


# ==================================================
# 3. SUBJECT ALTERNATIVE NAME
# ==================================================

def analyze_san(cert):
    san = get_extension(
        cert,
        x509.SubjectAlternativeName
    )

    if san is None:
        return {
            "dns_names": [],
            "ip_addresses": [],
            "email_addresses": [],
            "uris": [],
            "total": 0,
        }

    dns_names = san.get_values_for_type(x509.DNSName)
    ip_addresses = [
        str(item)
        for item in san.get_values_for_type(x509.IPAddress)
    ]
    emails = san.get_values_for_type(x509.RFC822Name)
    uris = san.get_values_for_type(
        x509.UniformResourceIdentifier
    )

    return {
        "dns_names": dns_names,
        "ip_addresses": ip_addresses,
        "email_addresses": emails,
        "uris": uris,
        "total": len(san),
    }


# ==================================================
# 4. BASIC CONSTRAINTS
# ==================================================

def analyze_basic_constraints(cert):
    extension = get_extension(
        cert,
        x509.BasicConstraints
    )

    if extension is None:
        return None

    return {
        "is_ca": extension.ca,
        "path_length": extension.path_length,
    }


# ==================================================
# 5. KEY USAGE
# ==================================================

def analyze_key_usage(cert):
    extension = get_extension(
        cert,
        x509.KeyUsage
    )

    if extension is None:
        return None

    fields = [
        "digital_signature",
        "content_commitment",
        "key_encipherment",
        "data_encipherment",
        "key_agreement",
        "key_cert_sign",
        "crl_sign",
    ]

    result = {}

    for field in fields:
        result[field] = getattr(extension, field)

    # These properties are only available when key_agreement is true.
    try:
        result["encipher_only"] = extension.encipher_only
        result["decipher_only"] = extension.decipher_only
    except ValueError:
        result["encipher_only"] = None
        result["decipher_only"] = None

    return result


# ==================================================
# 6. EXTENDED KEY USAGE
# ==================================================

EKU_LABELS = {
    ExtendedKeyUsageOID.SERVER_AUTH.dotted_string:
        "TLS Web Server Authentication",

    ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string:
        "TLS Web Client Authentication",

    ExtendedKeyUsageOID.CODE_SIGNING.dotted_string:
        "Code Signing",

    ExtendedKeyUsageOID.EMAIL_PROTECTION.dotted_string:
        "Email Protection",

    ExtendedKeyUsageOID.TIME_STAMPING.dotted_string:
        "Time Stamping",

    ExtendedKeyUsageOID.OCSP_SIGNING.dotted_string:
        "OCSP Signing",
}


def analyze_extended_key_usage(cert):
    extension = get_extension(
        cert,
        x509.ExtendedKeyUsage
    )

    if extension is None:
        return None

    result = []

    for oid in extension:
        dotted_oid = oid.dotted_string

        result.append({
            "oid": dotted_oid,
            "purpose": EKU_LABELS.get(
                dotted_oid,
                "Other"
            ),
        })

    return result


# ==================================================
# 7. SUBJECT KEY IDENTIFIER
# ==================================================

def analyze_subject_key_identifier(cert):
    extension = get_extension(
        cert,
        x509.SubjectKeyIdentifier
    )

    if extension is None:
        return None

    return extension.digest.hex().upper()


# ==================================================
# 8. AUTHORITY KEY IDENTIFIER
# ==================================================

def analyze_authority_key_identifier(cert):
    extension = get_extension(
        cert,
        x509.AuthorityKeyIdentifier
    )

    if extension is None:
        return None

    return {
        "key_identifier": (
            extension.key_identifier.hex().upper()
            if extension.key_identifier is not None
            else None
        ),
        "authority_cert_serial_number": (
            format(
                extension.authority_cert_serial_number,
                "X"
            )
            if extension.authority_cert_serial_number is not None
            else None
        ),
    }


# ==================================================
# 9. AUTHORITY INFORMATION ACCESS
# ==================================================

def analyze_authority_information_access(cert):
    extension = get_extension(
        cert,
        x509.AuthorityInformationAccess
    )

    if extension is None:
        return {
            "ocsp_urls": [],
            "ca_issuer_urls": [],
        }

    ocsp_urls = []
    ca_issuer_urls = []

    for item in extension:
        value = format_general_name(
            item.access_location
        )

        if item.access_method == AuthorityInformationAccessOID.OCSP:
            ocsp_urls.append(value)

        elif item.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
            ca_issuer_urls.append(value)

    return {
        "ocsp_urls": ocsp_urls,
        "ca_issuer_urls": ca_issuer_urls,
    }


# ==================================================
# 10. CRL DISTRIBUTION POINTS
# ==================================================

def analyze_crl_distribution_points(cert):
    extension = get_extension(
        cert,
        x509.CRLDistributionPoints
    )

    if extension is None:
        return []

    urls = []

    for point in extension:
        if point.full_name:
            for name in point.full_name:
                urls.append(format_general_name(name))

    return urls


# ==================================================
# 11. CERTIFICATE POLICIES
# ==================================================

def analyze_certificate_policies(cert):
    extension = get_extension(
        cert,
        x509.CertificatePolicies
    )

    if extension is None:
        return []

    result = []

    for policy in extension:
        result.append({
            "policy_oid": policy.policy_identifier.dotted_string,
            "qualifiers": [
                str(value)
                for value in (policy.policy_qualifiers or [])
            ],
        })

    return result


# ==================================================
# 12. FULL CERTIFICATE ANALYSIS
# ==================================================

def analyze_single_certificate(cert_der: bytes) -> dict:
    try:
        cert = x509.load_der_x509_certificate(cert_der)

    except ValueError as exc:
        raise TLSScanError(
            "Không thể đọc chứng chỉ X.509."
        ) from exc

    now = datetime.now(timezone.utc)

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    remaining_seconds = (not_after - now).total_seconds()
    remaining_days = int(remaining_seconds // 86400)

    if now < not_before:
        validity_status = "not_yet_valid"
    elif now > not_after:
        validity_status = "expired"
    else:
        validity_status = "valid"

    # Public key
    public_key = analyze_public_key(cert.public_key())

    # Signature
    try:
        signature_hash = cert.signature_hash_algorithm
        signature_hash_name = (
            signature_hash.name
            if signature_hash is not None
            else None
        )
    except Exception:
        signature_hash_name = None

    # Basic constraints
    basic_constraints = analyze_basic_constraints(cert)

    # Extensions
    extensions = [
        {
            "oid": extension.oid.dotted_string,
            "critical": extension.critical,
            "recognized": not isinstance(
                extension.value,
                x509.UnrecognizedExtension
            ),
        }
        for extension in cert.extensions
    ]

    unknown_critical_extensions = [
        item["oid"]
        for item, extension in zip(
            extensions,
            cert.extensions
        )
        if item["critical"] and not item["recognized"]
    ]

    common_names = cert.subject.get_attributes_for_oid(
        NameOID.COMMON_NAME
    )

    common_name = (
        common_names[0].value
        if common_names
        else None
    )

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),

        "subject_attributes": get_name_attributes(
            cert.subject
        ),

        "issuer_attributes": get_name_attributes(
            cert.issuer
        ),

        "common_name": common_name,

        "serial_number": format(
            cert.serial_number,
            "X"
        ),

        "version": cert.version.name,

        "validity": {
            "valid_from": not_before.isoformat(),
            "valid_until": not_after.isoformat(),
            "status": validity_status,
            "remaining_days": remaining_days,
        },

        "public_key": public_key,

        "signature": {
            "algorithm_oid": (
                cert.signature_algorithm_oid.dotted_string
            ),
            "hash_algorithm": signature_hash_name,
        },

        "san": analyze_san(cert),

        "basic_constraints": basic_constraints,

        "key_usage": analyze_key_usage(cert),

        "extended_key_usage": (
            analyze_extended_key_usage(cert)
        ),

        "subject_key_identifier": (
            analyze_subject_key_identifier(cert)
        ),

        "authority_key_identifier": (
            analyze_authority_key_identifier(cert)
        ),

        "authority_information_access": (
            analyze_authority_information_access(cert)
        ),

        "crl_distribution_points": (
            analyze_crl_distribution_points(cert)
        ),

        "certificate_policies": (
            analyze_certificate_policies(cert)
        ),

        "extensions": extensions,

        "unknown_critical_extensions": (
            unknown_critical_extensions
        ),

        "sha256_fingerprint": cert.fingerprint(
            hashes.SHA256()
        ).hex(":").upper(),
    }


# ==================================================
# 13. CERTIFICATE CHAIN ANALYSIS
# ==================================================

def summarize_chain_certificate(
    cert_der: bytes,
    position: int
) -> dict:
    cert = x509.load_der_x509_certificate(cert_der)

    constraints = analyze_basic_constraints(cert)

    return {
        "position": position,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "common_name": (
            next(
                iter(
                    cert.subject.get_attributes_for_oid(
                        NameOID.COMMON_NAME
                    )
                ),
                None,
            ).value
            if cert.subject.get_attributes_for_oid(
                NameOID.COMMON_NAME
            )
            else None
        ),
        "is_ca": (
            constraints["is_ca"]
            if constraints is not None
            else False
        ),
        "valid_from": cert.not_valid_before_utc.isoformat(),
        "valid_until": cert.not_valid_after_utc.isoformat(),
        "sha256_fingerprint": cert.fingerprint(
            hashes.SHA256()
        ).hex(":").upper(),
    }


def get_certificate_chain(tls_socket, verified: bool):
    """
    Python 3.13 supports get_verified_chain() and
    get_unverified_chain() on SSLSocket.
    """

    method_name = (
        "get_verified_chain"
        if verified
        else "get_unverified_chain"
    )

    method = getattr(tls_socket, method_name, None)

    if method is None:
        # Older Python versions: fall back to leaf certificate.
        leaf = tls_socket.getpeercert(binary_form=True)

        return (
            [leaf] if leaf else [],
            "leaf_certificate_only",
        )

    try:
        chain = method()

    except (ssl.SSLError, ValueError):
        chain = []

    if chain:
        return (
            chain,
            "verified" if verified else "unverified",
        )

    # A resumed TLS session may not provide a full chain.
    leaf = tls_socket.getpeercert(binary_form=True)

    return (
        [leaf] if leaf else [],
        "leaf_certificate_only",
    )


# ==================================================
# 14. MAIN CERTIFICATE ANALYZER
# ==================================================

def analyze_certificate_host(value: str) -> dict:
    domain = normalize_domain(value)

    public_ips = resolve_public_ips(domain)

    last_error = None

    for ip in public_ips:
        tls_socket = None

        try:
            verified = True
            verification_error = None

            try:
                # Attempt normal certificate validation.
                tls_socket = open_tls_connection(
                    domain,
                    ip,
                    verify=True,
                )

            except ssl.SSLCertVerificationError as exc:
                verified = False

                verification_error = getattr(
                    exc,
                    "verify_message",
                    str(exc),
                )

                # Connect only to inspect the certificate.
                # This fallback does NOT make the certificate trusted.
                tls_socket = open_tls_connection(
                    domain,
                    ip,
                    verify=False,
                )

            leaf_der = tls_socket.getpeercert(
                binary_form=True
            )

            if not leaf_der:
                raise TLSScanError(
                    "Máy chủ không cung cấp chứng chỉ."
                )

            certificate = analyze_single_certificate(
                leaf_der
            )

            chain_der, chain_source = get_certificate_chain(
                tls_socket,
                verified,
            )

            chain = []

            for index, cert_der in enumerate(chain_der):
                try:
                    chain.append(
                        summarize_chain_certificate(
                            cert_der,
                            index + 1,
                        )
                    )
                except (ValueError, TypeError):
                    continue

            return {
                "domain": domain,
                "server_ip": ip,
                "port": 443,

                "scan_time": datetime.now(
                    timezone.utc
                ).isoformat(),

                "verification": {
                    "verified": verified,
                    "error": verification_error,
                },

                "certificate": certificate,

                "certificate_chain": {
                    "source": chain_source,
                    "count": len(chain),
                    "certificates": chain,
                },
            }

        except TLSScanError:
            raise

        except (
            OSError,
            ssl.SSLError,
            socket.timeout,
            ValueError,
        ) as exc:
            last_error = exc

        finally:
            if tls_socket is not None:
                try:
                    tls_socket.close()
                except OSError:
                    pass

    raise TLSScanError(
        "Không thể phân tích chứng chỉ của website. "
        f"Chi tiết: {last_error}"
    )
