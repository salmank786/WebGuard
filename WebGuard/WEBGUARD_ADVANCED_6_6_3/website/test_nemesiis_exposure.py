# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""NemesIIS exposure check (3.21). Synthetic headers only; temporary database for the route test."""
import json, sqlite3, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, '.')
import nemesiis_exposure as ne


class ClassifyTests(unittest.TestCase):
    def test_iis_server_is_likely(self):
        self.assertEqual(ne.classify({'Server': 'Microsoft-IIS/10.0'})[0], 'likely')

    def test_aspnet_version_is_likely(self):
        self.assertEqual(ne.classify({'X-AspNet-Version': '4.0.30319'})[0], 'likely')

    def test_powered_by_or_cookie_is_possible(self):
        self.assertEqual(ne.classify({'x-powered-by': 'ASP.NET'})[0], 'possible')
        v, ev = ne.classify({'set-cookie': 'ASP.NET_SessionId=secretvalue; path=/'})
        self.assertEqual(v, 'possible')
        self.assertNotIn('secretvalue', ' '.join(ev))            # cookie values never shown

    def test_cdn_hidden_other_and_unknown(self):
        self.assertEqual(ne.classify({'server': 'cloudflare'})[0], 'hidden')
        self.assertEqual(ne.classify({'server': 'nginx'})[0], 'not_iis')
        self.assertEqual(ne.classify({})[0], 'unknown')

    def test_iis_marker_beats_cdn(self):
        self.assertEqual(ne.classify({'server': 'cloudflare', 'x-aspnet-version': '4.0'})[0], 'likely')


class AssessTests(unittest.TestCase):
    def test_worst_page_wins_and_sorted(self):
        scans = [{'base_url': 'https://a.example', 'started_utc': '2026-12-10T09:00:00Z',
                  'pages': [{'url': 'https://a.example/', 'headers': {'server': 'nginx'}},
                            {'url': 'https://a.example/app', 'headers': {'x-powered-by': 'ASP.NET'}}]},
                 {'base_url': 'https://b.example', 'started_utc': '2026-12-10T09:00:00Z',
                  'pages': [{'url': 'https://b.example/', 'headers': {'server': 'Microsoft-IIS/10.0'}}]}]
        rows = ne.assess(scans)
        self.assertEqual([(r['site'], r['verdict']) for r in rows], [('b.example', 'likely'), ('a.example', 'possible')])

    def test_monitor_without_fingerprint_is_unknown(self):
        rows = ne.assess([], [('https://c.example', {'up': True, 'headers': {}})])
        self.assertEqual(rows[0]['verdict'], 'unknown')
        self.assertEqual(rows[0]['advice'], ne.MONITOR_PENDING)

    def test_other_server_beats_unknown(self):
        scans = [{'base_url': 'https://n.example', 'pages': [{'url': 'https://n.example/', 'headers': {}},
                                                            {'url': 'https://n.example/x', 'headers': {'server': 'nginx'}}]}]
        self.assertEqual(ne.assess(scans)[0]['verdict'], 'not_iis')
        self.assertEqual(ne.assess([{'base_url': 'https://n.example', 'pages': [{'url': 'https://n.example/', 'headers': {'server': 'nginx'}}]}])[0]['verdict'], 'not_iis')

    def test_monitor_fingerprint_used(self):
        rows = ne.assess([], [('https://d.example', {'up': True, 'ts': '2026-12-10T09:00:00Z', 'server_info': {'server': 'Microsoft-IIS/8.5'}})])
        self.assertEqual((rows[0]['verdict'], rows[0]['sources']), ('likely', ['monitor']))


class MonitorProbeTests(unittest.TestCase):
    def test_probe_stores_server_info_and_cookie_names_only(self):
        import monitor

        class Resp:
            status_code = 200
            encoding = 'utf-8'
            headers = {'Server': 'Microsoft-IIS/10.0', 'X-Powered-By': 'ASP.NET'}
            cookies = {'ASP.NET_SessionId': 'secretvalue'}
            def iter_content(self, n): yield b'<html></html>'
            def __enter__(self): return self
            def __exit__(self, *a): return False

        with mock.patch.object(monitor.requests, 'get', return_value=Resp()):
            snap = monitor.probe('http://example.test/', resolver=lambda h, p: ['93.184.216.34'], tls_fn=lambda *a, **k: {})
        self.assertEqual(snap['server_info']['server'], 'Microsoft-IIS/10.0')
        self.assertEqual(snap['server_info']['set-cookie'], 'ASP.NET_SessionId')
        self.assertNotIn('secretvalue', json.dumps(snap))


class RouteTests(unittest.TestCase):
    def test_route_reads_saved_scans(self):
        import server
        with tempfile.TemporaryDirectory() as t:
            db = Path(t) / 'h.sqlite3'
            with mock.patch.object(server, 'HISTORY_DB', db), mock.patch.object(server, 'BACKUP_DIR', Path(t) / 'b'), \
                 mock.patch.object(server.MONITOR, 'db_path', Path(t) / 'm.sqlite3'):
                server.init_history()
                result = {'base_url': 'https://shop.example/', 'started_utc': '2026-12-10T09:00:00Z',
                          'pages': [{'url': 'https://shop.example/', 'headers': {'server': 'Microsoft-IIS/10.0'}}],
                          'summary': {'pages': 1, 'findings_for_review': 0, 'orphan_candidates': 0}}
                server.save_scan(result, 'quick', 1.0)
                d = server.app.test_client().get('/api/nemesiis/exposure').get_json()
        self.assertEqual(d['counts']['likely'], 1)
        self.assertEqual(d['sites'][0]['site'], 'shop.example')


if __name__ == '__main__':
    unittest.main()
