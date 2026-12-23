# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Security header fix generator tests (3.22). Routes use a temporary database; the real one is never touched."""
import json, sqlite3, sys, tempfile, unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock
sys.path.insert(0, '.')
import header_fix as H

ALL = ['strict-transport-security', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'content-security-policy']


class LogicTests(unittest.TestCase):
    def test_guess_server(self):
        self.assertEqual(H.guess_server({'server': 'Microsoft-IIS/10.0'}), 'iis'); self.assertEqual(H.guess_server({'Server': 'nginx/1.25.3'}), 'nginx')
        self.assertEqual(H.guess_server({'server': 'Apache/2.4.58 (Ubuntu)'}), 'apache'); self.assertEqual(H.guess_server({'server': 'Caddy'}), 'caddy')
        self.assertIsNone(H.guess_server({'server': 'cloudflare'})); self.assertIsNone(H.guess_server(None))

    def test_missing_from_scan_counts_pages(self):
        scan = {'pages': [{'security_headers': {'content-security-policy': False, 'strict-transport-security': True, 'referrer-policy': False}},
                          {'security_headers': {'content-security-policy': False, 'strict-transport-security': False, 'x-unknown': False}}, {'url': 'no header data'}]}
        counts, pages = H.missing_from_scan(scan)
        self.assertEqual((counts, pages), ({'content-security-policy': 2, 'referrer-policy': 1, 'strict-transport-security': 1}, 2))
        self.assertEqual(H.missing_from_scan({}), ({}, 0))

    def test_every_server_gets_only_known_values(self):
        known = {h[0] for h in H.HEADERS.values()}
        for server in H.SERVERS:
            out = H.render('shop.example.org', server, ALL)
            self.assertEqual([h['name'] for h in out['headers']], [H.HEADERS[k][0] for k in H.ORDER])
            for h in out['headers']:
                self.assertIn(h['name'], known); self.assertIn(h['name'], out['text']); self.assertIn(h['value'], out['text'].replace('&apos;', "'").replace('&quot;', '"'))
            self.assertTrue(out['notes'])

    def test_nginx_apache_caddy_have_no_unexpected_lines(self):
        for server, ok in {'nginx': lambda l: l.startswith('add_header ') and l.endswith('always;'),
                           'apache': lambda l: l.strip() in ('<IfModule mod_headers.c>', '</IfModule>') or l.strip().startswith('Header always set '),
                           'caddy': lambda l: l == 'header {' or l == '}' or l.startswith('    ')}.items():
            for line in H.render('s.example.org', server, ALL)['text'].splitlines():
                self.assertTrue(line.startswith('#') or ok(line), f'{server}: {line!r}')

    def test_iis_output_is_valid_xml_with_every_header(self):
        root = ET.fromstring(H.render('shop.example.org', 'iis', ALL)['text'].split('?>', 1)[1].strip())
        adds = root.findall('./system.webServer/httpProtocol/customHeaders/add')
        self.assertEqual([a.get('name') for a in adds], [H.HEADERS[k][0] for k in H.ORDER])
        self.assertEqual([a.get('value') for a in adds][-1], H.HEADERS['content-security-policy'][1])           # quotes survive XML escaping

    def test_hostile_site_name_can_not_inject_config(self):
        evil = 'a.com\nadd_header X-Evil "1"; --><script>alert(1)</script>'
        for server in H.SERVERS:
            text = H.render(evil, server, ALL)['text']
            rules = [l for l in text.splitlines() if not l.lstrip().startswith(('#', '<!--', '<?xml'))]
            self.assertFalse(any('X-Evil' in l for l in rules), f'{server}: hostile text reached a rule line')
            self.assertNotIn('<script>', text); self.assertNotIn('"1"', text)
            self.assertEqual(len([l for l in text.splitlines() if 'WebGuard header fix for' in l]), 1)          # the name stays on one comment line
        ET.fromstring(H.render(evil, 'iis', ALL)['text'].split('?>', 1)[1].strip())                           # still well-formed XML

    def test_hsts_skipped_on_plain_http_and_csp_is_report_only(self):
        out = H.render('shop.example.org', 'nginx', ALL, https=False)
        self.assertNotIn('Strict-Transport-Security', out['text']); self.assertEqual(out['skipped'][0]['name'], 'Strict-Transport-Security')
        self.assertIn('Content-Security-Policy-Report-Only', out['text']); self.assertNotIn('add_header Content-Security-Policy ', out['text'])

    def test_nothing_missing_and_bad_server(self):
        self.assertIn('Nothing to add', H.render('s', 'nginx', [])['text'])
        with self.assertRaises(ValueError):
            H.render('s', 'lighttpd', ALL)


class RouteTests(unittest.TestCase):
    def setUp(self):
        import server
        self.server = server
        self.patch = mock.patch.object(server, 'HISTORY_DB', Path(tempfile.mkdtemp()) / 't.sqlite3'); self.patch.start()
        server.init_history()
        self.c = server.app.test_client()
        scan = {'base_url': 'https://shop.example.org', 'started_utc': '2026-12-01T10:00:00Z', 'pages': [
            {'url': 'https://shop.example.org/', 'headers': {'server': 'nginx/1.25'}, 'security_headers': {k: (k == 'x-content-type-options') for k in ALL}}]}
        with sqlite3.connect(server.HISTORY_DB) as db:
            cols = [r[1] for r in db.execute('PRAGMA table_info(scans)')]
            row = {'scan_id': 'abc', 'started_utc': scan['started_utc'], 'base_url': scan['base_url'], 'mode': 'quick', 'pages': 1, 'findings': 0,
                   'orphans': 0, 'duration': 1.0, 'result_json': json.dumps(scan)}
            db.execute(f"INSERT INTO scans ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", [row.get(c, 0) for c in cols])

    def tearDown(self):
        self.patch.stop()

    def test_sites_list_guess_and_missing(self):
        d = self.c.get('/api/header-fix/sites').get_json()
        self.assertEqual([x['key'] for x in d['servers']], ['nginx', 'apache', 'iis', 'caddy'])            # our order, not alphabetical
        self.assertEqual(len(d['sites']), 1); s = d['sites'][0]
        self.assertEqual((s['site'], s['server_guess'], s['https'], s['pages']), ('https://shop.example.org', 'nginx', True, 1))
        self.assertNotIn('x-content-type-options', s['missing']); self.assertEqual(len(s['missing']), 4)

    def test_generate_and_download(self):
        r = self.c.get('/api/header-fix?site=https://shop.example.org&server=apache').get_json()
        self.assertIn('Header always set Referrer-Policy', r['text']); self.assertNotIn('X-Content-Type-Options', r['text'])
        d = self.c.get('/api/header-fix?site=https://shop.example.org&server=nginx&download=1')
        self.assertIn('attachment', d.headers['Content-Disposition']); self.assertIn('add_header Strict-Transport-Security', d.get_data(as_text=True))

    def test_only_scanned_sites_and_known_servers(self):
        self.assertEqual(self.c.get('/api/header-fix?site=https://other.example.org&server=nginx').status_code, 404)
        self.assertEqual(self.c.get('/api/header-fix?site=https://shop.example.org&server=lighttpd').status_code, 400)
        self.assertEqual(self.c.get('/api/header-fix?site=file:///etc/passwd&server=nginx').status_code, 404)


if __name__ == '__main__':
    unittest.main()
