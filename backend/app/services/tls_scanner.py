
from __future__ import annotations

import ipaddress
import re
import socket
import ssl

from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    rsa,
    ec,
    ed25519,
    ed448,
)
from cryptography.x509.oid import NameOID


class TLSScanError(Exception):
    """Errors raised while scanning a TLS endpoint."""


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

TLS_TIMEOUT = 6
HTTP_TIMEOUT = 5

MAX_HTTP_HEADER_SIZE = 32768
MAX_REDIRECTS = 5

REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}


# --------------------------------------------------
# 1. Validate and normalize domain
# --------------------------------------------------

def normalize_domain(value: str) -> str:
    value = value.strip()

    if not value:
        raise TLSScanError("Vui lòng nhập tên miền.")

    if "://" in value:
        parsed = urlsplit(value)

        if parsed.scheme.lower() not in ("http", "https"):
            raise TLSScanError("Chỉ hỗ trợ HTTP hoặc HTTPS.")

        if (
            parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise TLSScanError(
                "Chỉ nhập tên miền, không nhập đường dẫn URL."
            )

        if parsed.username or parsed.password:
            raise TLSScanError("URL không được chứa thông tin đăng nhập.")

        try:
            if parsed.port not in (None, 443):
                raise TLSScanError(
                    "TLS Scanner hiện chỉ hỗ trợ cổng 443."
                )
        except ValueError:
            raise TLSScanError("Cổng kết nối không hợp lệ.")

        host = parsed.hostname

    else:
        if any(char in value for char in "/?#@:"):
            raise TLSScanError(
                "Vui lòng nhập tên miền hợp lệ, không kèm đường dẫn."
            )

        host = value

    if not host:
        raise TLSScanError("Tên miền không hợp lệ.")

    try:
        host = (
            host.rstrip(".")
            .encode("idna")
            .decode("ascii")
            .lower()
        )
    except UnicodeError:
        raise TLSScanError("Tên miền không hợp lệ.")

    # Do not allow direct IP input.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise TLSScanError(
            "Vui lòng nhập tên miền thay vì địa chỉ IP."
        )

    if len(host) > 253:
        raise TLSScanError("Tên miền quá dài.")

    labels = host.split(".")

    if len(labels) < 2:
        raise TLSScanError(
            "Tên miền phải có ít nhất hai thành phần."
        )

    pattern = re.compile(
        r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
    )

    if any(not pattern.fullmatch(label) for label in labels):
        raise TLSScanError("Cấu trúc tên miền không hợp lệ.")

    return host


# --------------------------------------------------
# 2. Resolve domain and block private destinations
# --------------------------------------------------

def resolve_public_ips(domain: str) -> list[str]:
    try:
        results = socket.getaddrinfo(
            domain,
            443,
            type=socket.SOCK_STREAM,
        )

    except socket.gaierror:
        raise TLSScanError(
            "Không thể phân giải tên miền. "
            "Vui lòng kiểm tra lại domain."
        )

    addresses = []

    for result in results:
        address = result[4][0].split("%")[0]

        try:
            ip = ipaddress.ip_address(address)

        except ValueError:
            continue

        # Only allow public IP addresses.
        if not ip.is_global:
            raise TLSScanError(
                "Tên miền phân giải đến địa chỉ IP không công khai. "
                "Đã từ chối kết nối."
            )

        if address not in addresses:
            addresses.append(address)

    if not addresses:
        raise TLSScanError(
            "Tên miền không có địa chỉ IP hợp lệ."
        )

    return addresses


# --------------------------------------------------
# 3. Create TLS connection
# --------------------------------------------------

def open_tls_connection(
    domain: str,
    ip: str,
    verify: bool = True,
):
    if verify:
        context = ssl.create_default_context()

    else:
        context = ssl.SSLContext(
            ssl.PROTOCOL_TLS_CLIENT
        )

        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    # Only support TLS 1.2 and later.
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    # Use HTTP/1.1 to read HTTP response headers.
    context.set_alpn_protocols(["http/1.1"])

    raw_socket = socket.create_connection(
        (ip, 443),
        timeout=TLS_TIMEOUT,
    )

    raw_socket.settimeout(HTTP_TIMEOUT)

    try:
        return context.wrap_socket(
            raw_socket,
            server_hostname=domain,
        )

    except Exception:
        raw_socket.close()
        raise


# --------------------------------------------------
# 4. Read certificate information
# --------------------------------------------------

def analyze_certificate(cert_der: bytes) -> dict:
    try:
        cert = x509.load_der_x509_certificate(cert_der)

    except ValueError:
        raise TLSScanError(
            "Không thể phân tích chứng chỉ X.509."
        )

    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()

    common_names = cert.subject.get_attributes_for_oid(
        NameOID.COMMON_NAME
    )

    common_name = (
        common_names[0].value
        if common_names
        else None
    )

    # Subject Alternative Name
    try:
        san_extension = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )

        dns_names = san_extension.value.get_values_for_type(
            x509.DNSName
        )

    except x509.ExtensionNotFound:
        dns_names = []

    # Public key
    public_key = cert.public_key()

    key_size = getattr(
        public_key,
        "key_size",
        None,
    )

    if isinstance(public_key, rsa.RSAPublicKey):
        key_algorithm = "RSA"

    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        key_algorithm = "ECDSA"

    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        key_algorithm = "Ed25519"

    elif isinstance(public_key, ed448.Ed448PublicKey):
        key_algorithm = "Ed448"

    else:
        key_algorithm = type(public_key).__name__

    # Certificate validity
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    now = datetime.now(timezone.utc)

    is_time_valid = not_before <= now <= not_after

    try:
        signature_hash = cert.signature_hash_algorithm

        signature_algorithm = (
            signature_hash.name
            if signature_hash
            else cert.signature_algorithm_oid.dotted_string
        )

    except Exception:
        signature_algorithm = (
            cert.signature_algorithm_oid.dotted_string
        )

    return {
        "subject": subject,
        "common_name": common_name,
        "issuer": issuer,
        "dns_names": dns_names,
        "serial_number": format(
            cert.serial_number,
            "X",
        ),
        "valid_from": not_before.isoformat(),
        "valid_until": not_after.isoformat(),
        "is_time_valid": is_time_valid,
        "signature_algorithm": signature_algorithm,
        "signature_algorithm_oid": (
            cert.signature_algorithm_oid.dotted_string
        ),
        "public_key_algorithm": key_algorithm,
        "public_key_size": key_size,
        "sha256_fingerprint": cert.fingerprint(
            hashes.SHA256()
        ).hex(":").upper(),
    }


# --------------------------------------------------
# 5. Parse HTTP response headers
# --------------------------------------------------

def parse_http_response(response: bytes) -> tuple[int, dict]:
    separator = b"\r\n\r\n"

    if separator not in response:
        raise OSError(
            "Máy chủ không trả về đầy đủ HTTP response headers."
        )

    header_bytes = response.split(separator, 1)[0]

    header_text = header_bytes.decode(
        "iso-8859-1",
        errors="replace",
    )

    lines = header_text.split("\r\n")

    if not lines:
        raise OSError("HTTP response không hợp lệ.")

    # Parse HTTP status line.
    status_match = re.match(
        r"^HTTP/\d+(?:\.\d+)?\s+(\d{3})",
        lines[0],
        re.IGNORECASE,
    )

    if not status_match:
        raise OSError("Không đọc được HTTP status code.")

    status_code = int(status_match.group(1))

    # Header names are case-insensitive.
    headers: dict[str, list[str]] = {}

    previous_header = None

    for line in lines[1:]:

        if not line:
            continue

        # Support folded headers.
        if line.startswith((" ", "\t")) and previous_header:
            headers[previous_header][-1] += (
                " " + line.strip()
            )
            continue

        if ":" not in line:
            continue

        name, value = line.split(":", 1)

        name = name.strip().lower()
        value = value.strip()

        headers.setdefault(name, []).append(value)

        previous_header = name

    return status_code, headers


# --------------------------------------------------
# 6. Send an HTTPS HEAD or GET request
# --------------------------------------------------

def request_https_headers(
    domain: str,
    ip: str,
    method: str,
    path: str,
    verify: bool = True,
) -> tuple[int, dict]:

    tls_socket = open_tls_connection(
        domain,
        ip,
        verify=verify,
    )

    try:
        target = path or "/"

        if not target.startswith("/"):
            target = "/" + target

        # Prevent HTTP request injection.
        if any(ord(char) < 32 or ord(char) == 127 for char in target):
            raise OSError("HTTP request path không hợp lệ.")

        target = quote(
            target,
            safe="/%?=&;,+:@-._~!$'()*",
        )

        request = (
            f"{method} {target} HTTP/1.1\r\n"
            f"Host: {domain}\r\n"
            f"User-Agent: TLSGuardian/2.0\r\n"
            f"Accept: */*\r\n"
            f"Accept-Encoding: identity\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        )

        tls_socket.sendall(
            request.encode("ascii")
        )

        response = bytearray()

        # Read headers only, not the entire response body.
        while len(response) < MAX_HTTP_HEADER_SIZE:

            chunk = tls_socket.recv(
                min(
                    4096,
                    MAX_HTTP_HEADER_SIZE - len(response),
                )
            )

            if not chunk:
                break

            response.extend(chunk)

            if b"\r\n\r\n" in response:
                break

        return parse_http_response(bytes(response))

    finally:
        try:
            tls_socket.close()

        except OSError:
            pass


# --------------------------------------------------
# 7. Validate HTTPS redirects
# --------------------------------------------------

def canonical_domain(domain: str) -> str:
    if domain.startswith("www."):
        return domain[4:]

    return domain


def validate_https_redirect(
    original_domain: str,
    current_url: str,
    location: str,
) -> tuple[str, str] | None:

    next_url = urljoin(
        current_url,
        location,
    )

    parsed = urlsplit(next_url)

    # Do not follow HTTP redirects.
    if parsed.scheme.lower() != "https":
        return None

    if not parsed.hostname:
        return None

    # Do not allow embedded credentials.
    if parsed.username or parsed.password:
        return None

    try:
        if parsed.port not in (None, 443):
            return None

    except ValueError:
        return None

    try:
        redirect_domain = normalize_domain(
            parsed.hostname
        )

    except TLSScanError:
        return None

    # Only follow redirects between the original domain
    # and its www alias.
    if (
        canonical_domain(original_domain)
        != canonical_domain(redirect_domain)
    ):
        return None

    path = parsed.path or "/"

    if parsed.query:
        path += "?" + parsed.query

    return redirect_domain, path


# --------------------------------------------------
# 8. Check HSTS for one HTTP method
# --------------------------------------------------

def check_hsts_method(
    domain: str,
    initial_ip: str,
    method: str,
    verify: bool = True,
) -> tuple[str | None, bool, list[str], list[str]]:

    current_domain = domain
    current_ip = initial_ip
    current_path = "/"

    checked_urls = []
    errors = []

    received_response = False

    for redirect_number in range(MAX_REDIRECTS + 1):

        current_url = (
            f"https://{current_domain}{current_path}"
        )

        checked_urls.append(current_url)

        # Use the original scan IP initially.
        # Resolve DNS again only for an allowed www alias.
        if current_domain == domain:
            candidate_ips = [current_ip]

        else:
            try:
                candidate_ips = resolve_public_ips(
                    current_domain
                )

            except TLSScanError as exc:
                errors.append(str(exc))

                return (
                    None,
                    received_response,
                    checked_urls,
                    errors,
                )

        response_data = None
        last_error = None

        # Try available public addresses.
        for candidate_ip in candidate_ips:

            try:
                status_code, headers = request_https_headers(
                    domain=current_domain,
                    ip=candidate_ip,
                    method=method,
                    path=current_path,
                    verify=verify,
                )

                response_data = (
                    status_code,
                    headers,
                )

                received_response = True

                break

            except (
                OSError,
                ssl.SSLError,
                socket.timeout,
            ) as exc:

                last_error = exc

                errors.append(
                    f"{method} {current_url}: {exc}"
                )

        if response_data is None:

            if last_error:
                errors.append(
                    f"Không thể kết nối HTTPS tới {current_domain}."
                )

            return (
                None,
                received_response,
                checked_urls,
                errors,
            )

        status_code, headers = response_data

        # Look for Strict-Transport-Security.
        hsts_values = headers.get(
            "strict-transport-security",
            [],
        )

        if hsts_values:
            return (
                hsts_values[0],
                received_response,
                checked_urls,
                errors,
            )

        # Follow HTTPS redirects when possible.
        if (
            status_code in REDIRECT_STATUS_CODES
            and "location" in headers
        ):

            location = headers["location"][0]

            redirect = validate_https_redirect(
                original_domain=domain,
                current_url=current_url,
                location=location,
            )

            if redirect is None:
                errors.append(
                    "Bỏ qua chuyển hướng không cùng miền "
                    "hoặc không sử dụng HTTPS."
                )

                return (
                    None,
                    received_response,
                    checked_urls,
                    errors,
                )

            current_domain, current_path = redirect

            if redirect_number == MAX_REDIRECTS:
                errors.append(
                    "Đã vượt quá giới hạn chuyển hướng HTTPS."
                )

                return (
                    None,
                    received_response,
                    checked_urls,
                    errors,
                )

            continue

        # No redirect and no HSTS header.
        return (
            None,
            received_response,
            checked_urls,
            errors,
        )

    return (
        None,
        received_response,
        checked_urls,
        errors,
    )


# --------------------------------------------------
# 9. Read HTTP Strict Transport Security
# --------------------------------------------------

def read_hsts(
    domain: str,
    ip: str,
    verify: bool = True,
) -> dict:

    checked_methods = []
    checked_urls = []
    errors = []

    any_response_received = False

    # Try HEAD first, then GET if necessary.
    for method in ("HEAD", "GET"):

        checked_methods.append(method)

        try:
            (
                hsts_header,
                response_received,
                method_urls,
                method_errors,
            ) = check_hsts_method(
                domain=domain,
                initial_ip=ip,
                method=method,
                verify=verify,
            )

            any_response_received = (
                any_response_received or response_received
            )

            checked_urls.extend(method_urls)
            errors.extend(method_errors)

            if hsts_header is not None:

                return {
                    "enabled": True,
                    "header": hsts_header,
                    "status": "detected",
                    "methods_checked": checked_methods,
                    "checked_urls": list(dict.fromkeys(checked_urls)),
                    "errors": errors[:10],
                }

        except Exception as exc:

            errors.append(
                f"Lỗi khi kiểm tra HSTS bằng {method}: {exc}"
            )

    # At least one HTTPS response was received,
    # but no Strict-Transport-Security header was found.
    if any_response_received:

        return {
            "enabled": False,
            "header": None,
            "status": "not_detected",
            "methods_checked": checked_methods,
            "checked_urls": list(dict.fromkeys(checked_urls)),
            "errors": errors[:10],
        }

    # No reliable response was received.
    return {
        "enabled": None,
        "header": None,
        "status": "error",
        "methods_checked": checked_methods,
        "checked_urls": list(dict.fromkeys(checked_urls)),
        "errors": errors[:10],
    }


# --------------------------------------------------
# 10. Main TLS scanning function
# --------------------------------------------------

def scan_tls_host(value: str) -> dict:

    domain = normalize_domain(value)

    public_ips = resolve_public_ips(domain)

    last_error = None

    for ip in public_ips:

        tls_socket = None

        try:
            certificate_verified = True
            verification_error = None

            try:
                # First attempt: verify certificate and hostname.
                tls_socket = open_tls_connection(
                    domain,
                    ip,
                    verify=True,
                )

            except ssl.SSLCertVerificationError as exc:

                # Retry only to inspect an invalid certificate.
                certificate_verified = False

                verification_error = getattr(
                    exc,
                    "verify_message",
                    str(exc),
                )

                tls_socket = open_tls_connection(
                    domain,
                    ip,
                    verify=False,
                )

            tls_version = tls_socket.version()

            cipher = tls_socket.cipher()

            cert_der = tls_socket.getpeercert(
                binary_form=True
            )

            if not cert_der:
                raise TLSScanError(
                    "Máy chủ không cung cấp chứng chỉ."
                )

            certificate = analyze_certificate(
                cert_der
            )

            # HSTS is checked through independent HTTPS requests.
            # This prevents a failed HEAD request from hiding
            # a valid HSTS header returned by GET.
            hsts_result = read_hsts(
                domain=domain,
                ip=ip,
                verify=certificate_verified,
            )

            return {
                "domain": domain,
                "server_ip": ip,
                "port": 443,

                "scan_time": datetime.now(
                    timezone.utc
                ).isoformat(),

                "tls": {
                    "version": tls_version,
                    "cipher_suite": cipher[0],
                    "cipher_protocol": cipher[1],
                    "secret_bits": cipher[2],
                    "alpn": tls_socket.selected_alpn_protocol(),
                },

                "certificate": {
                    **certificate,
                    "verified": certificate_verified,
                    "verification_error": verification_error,
                },

                "security": {
                    "certificate_verified": certificate_verified,

                    "certificate_time_valid": certificate[
                        "is_time_valid"
                    ],

                    "hsts_enabled": hsts_result["enabled"],

                    "hsts_header": hsts_result["header"],

                    "hsts_check_status": hsts_result["status"],

                    "hsts_checked_methods": (
                        hsts_result["methods_checked"]
                    ),

                    "hsts_checked_urls": (
                        hsts_result["checked_urls"]
                    ),

                    "hsts_check_errors": (
                        hsts_result["errors"]
                    ),
                },
            }

        except TLSScanError:
            raise

        except (
            OSError,
            ssl.SSLError,
            socket.timeout,
        ) as exc:

            last_error = exc

        finally:

            if tls_socket is not None:

                try:
                    tls_socket.close()

                except OSError:
                    pass

    raise TLSScanError(
        "Không thể thiết lập kết nối TLS 1.2/1.3. "
        f"Chi tiết: {last_error}"
    )
