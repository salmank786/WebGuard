# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest
from cert_intel import CertReport, _evaluate, _hostname_matches


class CertificateIntelligenceTests(unittest.TestCase):
    def test_exact_dns_name(self):
        self.assertTrue(_hostname_matches("example.com", ["example.com"]))

    def test_single_level_wildcard(self):
        self.assertTrue(_hostname_matches("www.example.com", ["*.example.com"]))
        self.assertFalse(_hostname_matches("a.b.example.com", ["*.example.com"]))

    def test_ip_san(self):
        self.assertTrue(_hostname_matches("192.0.2.10", ["192.0.2.10"]))
        self.assertFalse(_hostname_matches("192.0.2.10", ["192.0.2.11"]))

    def test_expired_certificate_generates_critical_finding(self):
        report = CertReport(host="example.com", port=443, days_remaining=-2,
                            hostname_match=True, chain_trusted=True,
                            signature_algorithm="sha256", key_type="RSA", key_size=2048,
                            tls_version="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256")
        from datetime import timedelta
        _evaluate(report, timedelta(days=90))
        self.assertTrue(any(f.title == "Certificate expired" and f.severity == "critical"
                            for f in report.findings))
        self.assertGreaterEqual(report.risk_score, 40)
        self.assertEqual(report.grade, "D")


class Fixes325Tests(unittest.TestCase):
    def test_every_finding_has_a_fix(self):
        from datetime import timedelta
        report = CertReport(host="example.com", port=443, days_remaining=-1, hostname_match=False, chain_trusted=False,
                            signature_algorithm="sha1", key_type="RSA", key_size=1024, tls_version="TLSv1",
                            cipher="RC4-MD5", sans=["*.example.com"])
        _evaluate(report, timedelta(days=800))
        self.assertGreaterEqual(len(report.findings), 9)
        for f in report.findings:
            self.assertTrue(f.fix, f.title)
        for days in (10, 25):
            r = CertReport(host="example.com", port=443, days_remaining=days, hostname_match=True, chain_trusted=True,
                           signature_algorithm="sha256", key_type="EC (secp256r1)", key_size=256, tls_version="TLSv1.2",
                           cipher="ECDHE-ECDSA-AES128-GCM-SHA256", has_sct=True, has_ocsp_or_crl=True)
            _evaluate(r, timedelta(days=90))
            self.assertTrue(all(f.fix for f in r.findings))

    def test_validity_does_not_touch_deprecated_properties(self):
        from datetime import datetime, timezone
        import cert_intel

        class NewCert:
            not_valid_before_utc = datetime(2026, 1, 1, tzinfo=timezone.utc)
            not_valid_after_utc = datetime(2027, 1, 1, tzinfo=timezone.utc)
            @property
            def not_valid_before(self):
                raise AttributeError("removed in a future cryptography")
            not_valid_after = not_valid_before

        nb, na = cert_intel._validity(NewCert())
        self.assertEqual((nb.year, na.year), (2026, 2027))

    def test_live_handshake_with_self_signed_certificate(self):
        """End to end against a local TLS server: self-signed, 10 days left."""
        import socket, ssl, tempfile, threading, os, warnings
        from datetime import datetime, timedelta, timezone
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        import cert_intel
        from pathlib import Path
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=10, hours=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False).sign(key, hashes.SHA256()))
        with tempfile.TemporaryDirectory() as t:
            cp, kp = os.path.join(t, "c.pem"), os.path.join(t, "k.pem")
            Path(cp).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            Path(kp).write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cp, kp)
            srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5)
            port = srv.getsockname()[1]
            stop = threading.Event()

            def serve():
                srv.settimeout(0.2)
                while not stop.is_set():
                    try:
                        c, _ = srv.accept()
                    except OSError:
                        continue
                    try:
                        with ctx.wrap_socket(c, server_side=True) as s2:
                            s2.recv(1)
                    except (ssl.SSLError, OSError):
                        pass
            th = threading.Thread(target=serve, daemon=True); th.start()
            try:
                with warnings.catch_warnings():
                    from cryptography.utils import CryptographyDeprecationWarning
                    warnings.simplefilter("error", CryptographyDeprecationWarning)      # the old date properties must not be used
                    rep = cert_intel.analyze("localhost", port, timeout=5)
            finally:
                stop.set(); th.join(2); srv.close()
        titles = {f.title: f for f in rep.findings}
        self.assertTrue(rep.self_signed)
        self.assertTrue(rep.hostname_match)
        self.assertEqual(rep.days_remaining, 10)
        self.assertIn("Certificate chain not trusted", titles)
        self.assertIn("Certificate expires very soon", titles)
        self.assertIn("trusted CA", titles["Certificate chain not trusted"].fix)
        self.assertIn("fix", cert_intel.to_dict(rep)["findings"][0])


if __name__ == "__main__":
    unittest.main()
