# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest
from cert_monitor import normalise

class CertificateMonitorInputTests(unittest.TestCase):
    def test_normalises_https_origin(self):
        self.assertEqual(normalise('https://Example.COM/'), 'https://example.com:443')
    def test_rejects_http(self):
        with self.assertRaises(ValueError): normalise('http://example.com')
    def test_rejects_path(self):
        with self.assertRaises(ValueError): normalise('https://example.com/admin')
    def test_rejects_credentials(self):
        with self.assertRaises(ValueError): normalise('https://user:pass@example.com')

if __name__=='__main__': unittest.main()


class CertificateMonitorTimelineTests(unittest.TestCase):
    def setUp(self):
        import tempfile, pathlib, cert_monitor
        self.cm = cert_monitor; self._old = cert_monitor.DB
        cert_monitor.DB = pathlib.Path(tempfile.mkdtemp()) / 'm.sqlite3'
        c = cert_monitor.connect()
        c.execute("INSERT INTO targets(id,url,created) VALUES(1,'https://a.test:443','2026-01-01')")
        rows = [('2026-01-01T00:00:00+00:00', 'F1', 'CA One', '2026-02-01T00:00:00+00:00', 5, 'B', 8),
                ('2026-01-20T00:00:00+00:00', 'F2', 'CA One', '2026-05-01T00:00:00+00:00', 90, 'A', 0),
                ('2026-02-10T00:00:00+00:00', 'F3', 'CA Two', '2026-06-01T00:00:00+00:00', 100, 'A', 0)]
        for ts, fp, iss, na, d, g, rs in rows:
            rep = {'issuer': iss, 'sha256_fingerprint': fp, 'grade': g, 'risk_score': rs, 'not_after': na}
            c.execute('INSERT INTO readings(target_id,checked,fingerprint,issuer,not_after,days_remaining,tls_version,cipher,grade,risk_score,report) VALUES(1,?,?,?,?,?,?,?,?,?,?)',
                      (ts, fp, iss, na, d, 'TLSv1.3', 'X', g, rs, __import__('json').dumps(rep)))
        c.commit(); c.close()

    def tearDown(self):
        self.cm.DB = self._old

    def test_events_detect_renewal_and_issuer_change(self):
        kinds = [e['kind'] for e in self.cm.timeline(1)['events']]
        self.assertEqual(kinds, ['first', 'renewed', 'issuer', 'renewed'])

    def test_compare_marks_changed_fields(self):
        r = self.cm.compare(1)
        self.assertTrue(r['available'])
        changed = {f['label'] for f in r['fields'] if f['changed']}
        self.assertIn('Issuer', changed); self.assertIn('SHA-256 fingerprint', changed)

    def test_compare_unavailable_with_one_certificate(self):
        c = self.cm.connect(); c.execute("INSERT INTO targets(id,url,created) VALUES(2,'https://b.test:443','2026-01-01')")
        c.execute("INSERT INTO readings(target_id,checked,fingerprint,report) VALUES(2,'2026-01-01T00:00:00+00:00','Z','{}')"); c.commit(); c.close()
        self.assertFalse(self.cm.compare(2)['available'])

if __name__ == '__main__': unittest.main()
