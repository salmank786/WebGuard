# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Passive SSL/TLS certificate intelligence for WebGuard.

Performs a normal TLS handshake and reads the peer certificate. It does not
send exploit payloads. Only assess systems you own or are authorised to test.
"""
import hashlib
import json
import socket
import ssl
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448
from cryptography.x509.oid import ExtensionOID, NameOID

WEAK_SIG = {"md5", "sha1"}
SEVERITY_POINTS = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}


@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    fix: str = ""


# 3.25: how to fix each finding. Plain steps for the people who run the server; WebGuard never changes the server itself.
FIXES = {
    "Certificate expired": "Renew the certificate now and install it on the server (with certbot: `certbot renew`; on IIS: import the new "
                           "certificate and select it in the site's https binding). Then turn on automatic renewal so it cannot lapse again.",
    "Certificate expires very soon": "Renew it this week and install it on the server. Check that automatic renewal is set up and working "
                                     "(for example `certbot renew --dry-run`).",
    "Certificate expires soon": "Plan the renewal now. If you use Let's Encrypt or another ACME client, check that automatic renewal is running.",
    "Certificate chain not trusted": "Install the full chain: your certificate plus the CA's intermediate certificate(s). nginx: point "
                                     "`ssl_certificate` at the full-chain file (for example fullchain.pem). Apache 2.4.8+: use the full-chain "
                                     "file in `SSLCertificateFile`. IIS: import the intermediate into the computer's Intermediate Certification "
                                     "Authorities store. A self-signed certificate must be replaced with one from a trusted CA.",
    "Hostname mismatch": "Get a certificate whose Subject Alternative Names include this exact host name (for example both example.com and "
                         "www.example.com), or make sure the server sends the right certificate for this name (SNI / the site's https binding).",
    "Weak signature algorithm": "Reissue the certificate with a SHA-256 (or stronger) signature. Every public CA issues SHA-256 by default.",
    "Weak RSA key": "Create a new key of at least 2048 bits (3072 is better) or use ECDSA P-256, request a new certificate for it, and install both.",
    "Weak EC key": "Create a new key on P-256 or P-384, request a new certificate for it, and install both.",
    "Weak DSA key": "Replace it with an RSA (2048+ bits) or ECDSA P-256 key and a new certificate. DSA is no longer used for websites.",
    "Deprecated TLS version negotiated": "Allow only TLS 1.2 and 1.3. nginx: `ssl_protocols TLSv1.2 TLSv1.3;`. Apache: "
                                         "`SSLProtocol -all +TLSv1.2 +TLSv1.3`. IIS/Windows: disable TLS 1.0 and 1.1 under the SCHANNEL "
                                         "Protocols registry keys and restart. Test on a copy first: very old clients will stop connecting.",
    "TLS 1.2 negotiated": "Optional: enable TLS 1.3 as well. nginx: add TLSv1.3 to `ssl_protocols` (needs OpenSSL 1.1.1+). Apache: add +TLSv1.3. "
                          "IIS: needs Windows Server 2022 or later. Keep TLS 1.2 on for older clients.",
    "Weak cipher negotiated": "Remove RC4, 3DES, NULL, EXPORT and MD5 ciphers and prefer AES-GCM or ChaCha20 suites. nginx: `ssl_ciphers`; "
                              "Apache: `SSLCipherSuite`; IIS/Windows: the SSL Cipher Suite Order group policy. A generator such as Mozilla's "
                              "SSL Configuration Generator gives a tested list for your server version.",
    "Long certificate validity": "No action now. At renewal, the CA will issue the shorter lifetime required at that time; automated renewal "
                                 "keeps this painless.",
    "Wildcard certificate": "Usually fine. If one server is compromised its key works for every subdomain, so keep the key on as few servers "
                            "as possible, or use separate certificates for important hosts.",
    "No embedded SCT detected": "Usually nothing to do: public CAs embed CT timestamps automatically. If this certificate is from a private "
                                "CA, that is expected; if it is from a public CA, ask the CA or reissue it.",
    "No revocation endpoint detected": "Certificates from public CAs normally include one. If this is a private or self-signed certificate, "
                                       "replace it with one from a trusted CA for public websites.",
}


@dataclass
class CertReport:
    host: str
    port: int
    subject_cn: str = ""
    issuer: str = ""
    serial: str = ""
    not_before: str = ""
    not_after: str = ""
    days_remaining: int = 0
    currently_valid: bool = False
    sans: list = field(default_factory=list)
    key_type: str = ""
    key_size: int = 0
    signature_algorithm: str = ""
    sha256_fingerprint: str = ""
    self_signed: bool = False
    hostname_match: bool = False
    chain_trusted: bool = False
    chain_error: str = ""
    tls_version: str = ""
    cipher: str = ""
    has_sct: bool = False
    has_ocsp_or_crl: bool = False
    findings: list = field(default_factory=list)
    risk_score: int = 0
    grade: str = ""


def _fetch_cert(host: str, port: int, timeout: float):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            return der, tls.version(), (tls.cipher() or ("", "", 0))[0]


def _validity(cert):
    """(not_before, not_after) as aware UTC datetimes. cryptography >= 42 has the *_utc properties; the old naive ones are
    deprecated and will be removed, so they are only touched when the new ones are missing (3.25 fix)."""
    if hasattr(cert, "not_valid_before_utc"):
        return cert.not_valid_before_utc, cert.not_valid_after_utc
    return (cert.not_valid_before.replace(tzinfo=timezone.utc), cert.not_valid_after.replace(tzinfo=timezone.utc))


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _verify_chain(host: str, port: int, timeout: float):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True, ""
    except ssl.SSLCertVerificationError as e:
        return False, e.verify_message
    except (ssl.SSLError, OSError) as e:
        return False, str(e)


def _hostname_matches(host: str, names: list) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return any(_is_ip(n) and ip == ipaddress.ip_address(n) for n in names)
    except ValueError:
        host = host.lower().rstrip(".")
    for name in names:
        name = str(name).lower().rstrip(".")
        if name == host:
            return True
        if name.startswith("*.") and host.count(".") == name.count(".") and host.split(".", 1)[1] == name[2:]:
            return True
    return False


def _key_info(pub):
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"EC ({pub.curve.name})", pub.key_size
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 448
    return type(pub).__name__, 0


def _cn(name):
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else name.rfc4514_string()


def analyze(host: str, port: int = 443, timeout: float = 8.0) -> CertReport:
    report = CertReport(host=host, port=port)
    der, report.tls_version, report.cipher = _fetch_cert(host, port, timeout)
    if not der:
        raise ValueError("The server completed the TLS handshake but sent no certificate.")
    cert = x509.load_der_x509_certificate(der)
    now = datetime.now(timezone.utc)
    nb, na = _validity(cert)
    report.subject_cn = _cn(cert.subject)
    report.issuer = _cn(cert.issuer)
    report.serial = format(cert.serial_number, "x")
    report.not_before, report.not_after = nb.isoformat(), na.isoformat()
    report.days_remaining = (na - now).days
    report.currently_valid = nb <= now <= na
    report.sha256_fingerprint = hashlib.sha256(der).hexdigest()
    report.self_signed = cert.subject == cert.issuer
    report.key_type, report.key_size = _key_info(cert.public_key())
    sig = cert.signature_hash_algorithm
    report.signature_algorithm = sig.name if sig else cert.signature_algorithm_oid._name

    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        report.sans = san_ext.get_values_for_type(x509.DNSName) + [
            str(v) for v in san_ext.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        report.sans = []
    report.hostname_match = _hostname_matches(host, report.sans or [report.subject_cn])

    try:
        report.has_sct = bool(cert.extensions.get_extension_for_oid(
            ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS))
    except x509.ExtensionNotFound:
        pass
    try:
        aia = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
        report.has_ocsp_or_crl = any(
            item.access_method == x509.oid.AuthorityInformationAccessOID.OCSP for item in aia)
    except x509.ExtensionNotFound:
        pass
    if not report.has_ocsp_or_crl:
        try:
            cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS)
            report.has_ocsp_or_crl = True
        except x509.ExtensionNotFound:
            pass

    report.chain_trusted, report.chain_error = _verify_chain(host, port, timeout)
    _evaluate(report, na - nb)
    return report


def _add(report, severity, title, detail):
    report.findings.append(Finding(severity, title, detail, FIXES.get(title, "")))


def _evaluate(report, lifetime):
    if report.days_remaining < 0:
        _add(report, "critical", "Certificate expired", f"Expired {-report.days_remaining} days ago.")
    elif report.days_remaining <= 14:
        _add(report, "high", "Certificate expires very soon", f"{report.days_remaining} days remaining.")
    elif report.days_remaining <= 30:
        _add(report, "medium", "Certificate expires soon", f"{report.days_remaining} days remaining.")

    if not report.chain_trusted:
        _add(report, "high", "Certificate chain not trusted", report.chain_error or "Verification failed.")
    if not report.hostname_match:
        _add(report, "high", "Hostname mismatch", f"{report.host} is not covered by the certificate names.")
    if report.signature_algorithm.lower() in WEAK_SIG:
        _add(report, "high", "Weak signature algorithm", report.signature_algorithm.upper())
    if report.key_type == "RSA" and report.key_size < 2048:
        _add(report, "high", "Weak RSA key", f"{report.key_size} bits (minimum 2048).")
    if report.key_type.startswith("EC") and report.key_size < 224:
        _add(report, "high", "Weak EC key", f"{report.key_size} bits.")
    if report.key_type == "DSA" and report.key_size < 2048:
        _add(report, "high", "Weak DSA key", f"{report.key_size} bits.")

    if report.tls_version in ("SSLv3", "TLSv1", "TLSv1.1"):
        _add(report, "high", "Deprecated TLS version negotiated", report.tls_version)
    elif report.tls_version == "TLSv1.2":
        _add(report, "info", "TLS 1.2 negotiated", "TLS 1.3 is preferred where supported.")
    if any(w in report.cipher.upper() for w in ("RC4", "3DES", "NULL", "EXPORT", "MD5")):
        _add(report, "high", "Weak cipher negotiated", report.cipher)

    # The certificate validity cap depends on issuance date and applicable CA/B Forum rules;
    # this static heuristic is deliberately not scored as a compliance failure.
    if lifetime.days > 398:
        _add(report, "info", "Long certificate validity", f"{lifetime.days} days; check the applicable issuance-date limit.")
    if report.sans and any(str(name).startswith("*.") for name in report.sans):
        _add(report, "low", "Wildcard certificate", "The certificate covers multiple subdomains.")
    if not report.has_sct and not report.self_signed:
        _add(report, "low", "No embedded SCT detected", "No embedded Certificate Transparency timestamp extension was found.")
    if not report.has_ocsp_or_crl and not report.self_signed:
        _add(report, "low", "No revocation endpoint detected", "No OCSP or CRL endpoint was found in the certificate.")

    report.risk_score = min(100, sum(SEVERITY_POINTS[f.severity] for f in report.findings))
    report.grade = ("A" if report.risk_score == 0 else "B" if report.risk_score <= 10 else
                    "C" if report.risk_score <= 25 else "D" if report.risk_score <= 50 else "F")


def to_dict(report):
    data = asdict(report)
    data["findings"] = [asdict(f) for f in report.findings]
    return data


def to_json(report):
    return json.dumps(to_dict(report), indent=2)
