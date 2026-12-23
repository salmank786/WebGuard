# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Route tests for the NemesIIS panel (3.19). Temporary database; the log lines are inert synthetic fixtures."""
import json, sqlite3, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, '.')
import server

HEADER = ('#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) '
          'cs(Referer) sc-status sc-substatus sc-win32-status time-taken\n')


def row(stem, status='200', ip='203.0.113.7'):
    return f'2026-12-10 09:00:00 10.0.0.5 GET {stem} - 80 - {ip} TestAgent - {status} 0 0 12\n'


class NemesiisRouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.patches = [mock.patch.object(server, 'HISTORY_DB', self.dir / 'h.sqlite3'),
                        mock.patch.object(server, 'BACKUP_DIR', self.dir / 'backups')]
        for p in self.patches:
            p.start()
        server.init_history()
        server.NEMESIIS_LAST.clear()
        self.c = server.app.test_client()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def configure(self, *paths):
        with sqlite3.connect(server.HISTORY_DB) as db:
            db.execute(server.ATTACK_SCHEMA)
            db.execute('INSERT OR REPLACE INTO attack_log_config (id, enabled, sources_json) VALUES (1,0,?)',
                       (json.dumps([{'path': str(p), 'label': p.name} for p in paths]),))

    def test_no_iis_source_is_a_plain_message(self):
        d = self.c.get('/api/nemesiis/logs').get_json()
        self.assertFalse(d['ran'])
        self.assertIn('IIS', d['message'])

    def test_scan_reads_only_iis_files_and_audits(self):
        iis = self.dir / 'u_ex261210.log'
        iis.write_text(HEADER + row('/default.aspx') + row('/app/..%2f..%2fx.aspx', '500'))
        apache = self.dir / 'access.log'
        apache.write_text('203.0.113.9 - - [10/Dec/2026:09:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "x"\n')
        self.configure(iis, apache)
        d = self.c.get('/api/nemesiis/logs?threshold=3').get_json()
        self.assertTrue(d['ran'])
        self.assertEqual([f['file'] for f in d['files']], ['u_ex261210.log'])
        self.assertEqual(len(d['skipped']), 1)
        self.assertEqual(d['stats']['rows'], 2)
        self.assertEqual(len(d['alerts']), 1)
        self.assertNotIn(str(self.dir), d['alerts'][0]['source_file'])     # file name only, no full path
        with sqlite3.connect(server.HISTORY_DB) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit_log WHERE action='nemesiis_log_check'").fetchone()[0], 1)
        rep = self.c.get('/api/nemesiis/report')
        self.assertEqual(rep.status_code, 200)
        self.assertIn('NemesIIS', rep.get_data(as_text=True))

    def test_report_needs_a_scan(self):
        self.assertEqual(self.c.get('/api/nemesiis/report').status_code, 404)

    def test_threshold_is_clamped(self):
        self.assertEqual(self.c.get('/api/nemesiis/logs?threshold=999').get_json()['threshold'], 10)
        self.assertEqual(self.c.get('/api/nemesiis/logs?threshold=x').get_json()['threshold'], 3)

    def test_host_rejects_bad_kb(self):
        r = self.c.get('/api/nemesiis/host?kb=KB1;rm')
        self.assertEqual(r.status_code, 400)

    def test_host_without_kb(self):
        d = self.c.get('/api/nemesiis/host').get_json()
        self.assertEqual(d['patch']['status'], 'NOT_CHECKED')
        self.assertIn('processes', d)


class BoundedReadTests(unittest.TestCase):
    def test_tail_keeps_fields_header(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / 'big.log'
            p.write_text(HEADER + row('/a.aspx') * 500 + row('/app/..%2fx.aspx'))
            alerts, stats = server.nemesiis_mod.analyse([str(p)], 3, max_bytes_per_file=2000)
            self.assertLess(stats['rows'], 501)
            self.assertEqual(len(alerts), 1)


if __name__ == '__main__':
    unittest.main()
