# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Route tests for the housekeeping and email-protection endpoints (temporary database, no real network)."""
import sqlite3, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, '.')
import server
import email_auth


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.patches = [mock.patch.object(server, 'HISTORY_DB', d / 'h.sqlite3'), mock.patch.object(server, 'BACKUP_DIR', d / 'backups')]
        for p in self.patches:
            p.start()
        self.monitor = server.monitor_mod.Monitor(server.HISTORY_DB)
        self.patches.append(mock.patch.object(server, 'MONITOR', self.monitor))
        self.patches[-1].start()
        server.EMAIL_AUTH_CACHE.clear()
        self.c = server.app.test_client()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def test_housekeeping_flow(self):
        d = self.c.get('/api/housekeeping').get_json()
        self.assertEqual(d['settings']['scan_keep_days'], 0)
        self.assertGreater(d['db_bytes'], 0)
        r = self.c.post('/api/housekeeping/settings', json={'scan_keep_days': 'x', 'check_keep_days': 0})
        self.assertEqual(r.status_code, 400)
        r = self.c.post('/api/housekeeping/settings', json={'scan_keep_days': 30, 'check_keep_days': 7})
        self.assertEqual(r.get_json()['settings']['check_keep_days'], 7)
        self.assertEqual(self.c.post('/api/housekeeping/prune').get_json()['removed'], {'scans': 0, 'monitor_checks': 0})
        made = self.c.post('/api/housekeeping/backup').get_json()['created']['name']
        self.assertEqual(self.c.get('/api/housekeeping/backup/' + made).status_code, 200)
        self.assertEqual(self.c.get('/api/housekeeping/backup/..%2Fh.sqlite3').status_code, 404)
        self.assertEqual(self.c.post('/api/housekeeping/restore', json={'name': made}).status_code, 400)       # needs confirm
        self.assertEqual(self.c.post('/api/housekeeping/restore', json={'name': 'nope.sqlite3', 'confirm': True}).status_code, 400)
        ok = self.c.post('/api/housekeeping/restore', json={'name': made, 'confirm': True})
        self.assertEqual(ok.status_code, 200)
        self.assertIn('safety_copy', ok.get_json()['restored'])

    def test_email_auth_route_uses_known_sites_and_caches(self):
        with sqlite3.connect(server.HISTORY_DB) as db:
            db.execute("INSERT INTO monitor_targets (url, interval_seconds, created_utc) VALUES ('https://www.example.com', 60, 'x')")
        zone = {'example.com': ['v=spf1 -all'], '_dmarc.example.com': ['v=DMARC1; p=reject; rua=mailto:a@example.com']}
        calls = []
        def fetch(name):
            calls.append(name)
            return zone.get(name, [])
        with mock.patch.object(email_auth, 'doh_fetch_txt', fetch), mock.patch.object(email_auth.check_domain, '__defaults__', (fetch,)):
            d = self.c.get('/api/email-auth').get_json()
            self.assertEqual([s['verdict'] for s in d['sites']], ['protected'])
            n = len(calls)
            self.c.get('/api/email-auth')
            self.assertEqual(len(calls), n)                                  # cached
            self.c.get('/api/email-auth?refresh=1')
            self.assertGreater(len(calls), n)
            self.assertEqual(self.c.get('/api/email-auth?site=other.example').status_code, 404)

    def test_failed_lookup_not_cached(self):
        with sqlite3.connect(server.HISTORY_DB) as db:
            db.execute("INSERT INTO monitor_targets (url, interval_seconds, created_utc) VALUES ('https://example.com', 60, 'x')")
        def boom(name):
            raise email_auth.LookupError_('offline')
        with mock.patch.object(email_auth.check_domain, '__defaults__', (boom,)):
            d = self.c.get('/api/email-auth').get_json()
        self.assertEqual(d['sites'][0]['verdict'], 'unknown')
        self.assertEqual(server.EMAIL_AUTH_CACHE, {})

    def test_comparison_and_changes_routes(self):
        import json
        snap = {'up': False, 'status': None, 'latency_ms': None, 'error': 'x', 'dns': [], 'headers': {}, 'tls': {'days_remaining': 9, 'chain_trusted': True}}
        good = {'up': True, 'status': 200, 'latency_ms': 80, 'error': None, 'dns': [], 'tls': {'days_remaining': 60, 'chain_trusted': True},
                'headers': {h: 'x' for h in server.monitor_mod.TRACKED_HEADERS}}
        with sqlite3.connect(server.HISTORY_DB) as db:
            for url, sn in (('https://down.example.org', snap), ('https://fine.example.org', good)):
                db.execute("INSERT INTO monitor_targets (url, interval_seconds, created_utc, last_snapshot_json) VALUES (?,60,'x',?)", (url, json.dumps(sn)))
        rows = self.c.get('/api/site-comparison').get_json()['sites']
        self.assertEqual([r['site'] for r in rows], ['down.example.org', 'fine.example.org'])      # worst first
        self.assertEqual(rows[1]['grade'], 'A')
        self.assertEqual((rows[1]['latency_ms'], rows[1]['tls_days'], rows[1]['missing_headers']), (80, 60, 0))
        self.assertEqual(self.c.get('/api/changes').status_code, 400)
        d = self.c.get('/api/changes?since=2020-01-01T00:00:00Z').get_json()
        self.assertIn('quiet', d)
        self.assertEqual(self.c.get('/api/changes?since=garbage').status_code, 400)

    def test_attack_log_routes(self):
        import time, attack_logs
        log = Path(self.tmp.name) / 'access.log'
        stamp = time.strftime('%d/%b/%Y:%H:%M:%S +0000', time.gmtime())
        log.write_text(f'45.60.1.9 - - [{stamp}] "GET /.env HTTP/1.1" 404 0 "-" "curl/8"\n45.60.1.9 - - [{stamp}] "GET / HTTP/1.1" 200 5 "-" "Mozilla"\n')
        fake = attack_logs.AttackMonitor(geo=attack_logs.GeoResolver(lambda ip: {'available': True, 'latitude': 1.5, 'longitude': 2.5, 'country': 'Testland'}, sync=True))
        with mock.patch.object(server, 'ATTACK', fake):
            self.assertEqual(self.c.get('/api/attack-logs/config').get_json(), {'enabled': False, 'sources': []})
            self.assertEqual(self.c.post('/api/attack-logs/config', json={'enabled': True, 'sources': []}).status_code, 400)
            bad = Path(self.tmp.name) / 'key.pem'; bad.write_text('x')
            self.assertEqual(self.c.post('/api/attack-logs/config', json={'enabled': True, 'sources': [{'path': str(bad)}]}).status_code, 400)
            ok = self.c.post('/api/attack-logs/config', json={'enabled': True, 'sources': [{'path': str(log), 'label': 'shop'}]})
            self.assertEqual(ok.status_code, 200)
            live = self.c.get('/api/attack-logs/live').get_json()
            self.assertEqual((live['enabled'], live['last_hour'], live['requests_seen']), (True, 1, 2))
            self.assertEqual(live['events'][0]['types'], ['sensitive_file_probe'])
            self.assertEqual(live['geo']['45.60.1.9']['country'], 'Testland')
            self.assertNotIn('Mozilla', str(live))                       # raw log lines are not returned
            self.assertEqual(self.c.get('/api/attack-logs/live?since=%d' % live['seq']).get_json()['events'], [])
            self.assertEqual(server.load_attack_config()['sources'][0]['label'], 'shop')
            self.c.post('/api/attack-logs/config', json={'enabled': False, 'sources': [{'path': str(log)}]})
            self.assertFalse(self.c.get('/api/attack-logs/live').get_json()['enabled'])

    def test_health_grades_include_fix_first(self):
        g = self.c.get('/api/health-grades').get_json()
        self.assertIn('sites', g)


if __name__ == '__main__':
    unittest.main()
