# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Block list tests (3.18). Every test uses a temporary database; WebGuard's real history database is never touched."""
import csv, io, os, sqlite3, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, '.')
import blocklist as B


class NormalizeTests(unittest.TestCase):
    def test_ips_networks_and_sites(self):
        cases = {'45.9.148.10': ('ip', '45.9.148.10'), ' 45.9.148.10 ': ('ip', '45.9.148.10'), '2001:DB8::0001': ('ip', '2001:db8::1'),
                 '[2001:db8::1]:443': ('ip', '2001:db8::1'), '45.9.148.10:8080': ('ip', '45.9.148.10'), '45.9.148.10/32': ('ip', '45.9.148.10'),
                 '45.9.148.0/24': ('cidr', '45.9.148.0/24'), '2001:db8::/48': ('cidr', '2001:db8::/48'),
                 'Example.ORG': ('domain', 'example.org'), 'https://User@Shop.Example.org:8443/a/b?x=1#y': ('domain', 'shop.example.org'), 'example.org.': ('domain', 'example.org')}
        for raw, want in cases.items():
            self.assertEqual(B.normalize(raw), want, raw)

    def test_bad_input_is_refused_with_a_message(self):
        for raw in ['', '   ', None, 'localhost', '999.1.1.1', '1.2.3', 'not a host', 'a..b.com', '-bad.example.org', '0.0.0.0', '224.0.0.1', '::',
                    '10.0.0.0/8', '45.9.0.0/15', '2001:db8::/16', '45.9.148.5/24', 'x' * 400, 'example.org; rm -rf /', "evil.com\nallow all"]:
            with self.assertRaises(ValueError, msg=repr(raw)):
                B.normalize(raw)

    def test_host_bits_message_suggests_the_network(self):
        with self.assertRaisesRegex(ValueError, r'45\.9\.148\.0/24'):
            B.normalize('45.9.148.5/24')

    def test_reason_is_single_line_and_limited(self):
        r = B.clean_reason('scanner\nallow all\x00\t' + 'x' * 500)
        self.assertNotIn('\n', r); self.assertEqual(len(r), B.MAX_REASON)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')

    def test_add_is_idempotent_list_and_remove(self):
        e, created = B.add(self.db, '45.9.148.10', 'scanner', now=0)
        self.assertTrue(created); self.assertEqual(e['created_utc'], '1970-01-01T00:00:00Z')
        e2, created2 = B.add(self.db, ' 45.9.148.10 ', 'other reason'); self.assertFalse(created2); self.assertEqual(e2['id'], e['id'])
        B.add(self.db, 'bad.example.org'); self.assertEqual([x['value'] for x in B.entries(self.db)], ['bad.example.org', '45.9.148.10'])
        self.assertTrue(B.remove(self.db, e['id'])); self.assertFalse(B.remove(self.db, e['id']))

    def test_list_limit(self):
        with mock.patch.object(B, 'MAX_ENTRIES', 2):
            B.add(self.db, '45.9.148.1'); B.add(self.db, '45.9.148.2')
            with self.assertRaisesRegex(ValueError, 'full'):
                B.add(self.db, '45.9.148.3')
            self.assertFalse(B.add(self.db, '45.9.148.2')[1])       # an existing entry is still accepted


class MatchTests(unittest.TestCase):
    def test_match_and_hits(self):
        db = sqlite3.connect(':memory:')
        a, _ = B.add(self.db if False else db, '45.9.148.10'); n, _ = B.add(db, '185.220.0.0/16'); B.add(db, 'bad.example.org')
        rows = B.entries(db)
        self.assertEqual([e['value'] for e in B.match_ip(rows, '185.220.101.7')], ['185.220.0.0/16']); self.assertEqual(B.match_ip(rows, 'nonsense'), [])
        ev = [{'ip': '45.9.148.10', 'ts': 100}, {'ip': '45.9.148.10', 'ts': 200}, {'ip': '185.220.1.1', 'ts': 150}, {'ip': '8.8.8.8', 'ts': 150}, {'ip': '45.9.148.10', 'ts': 10}]
        per, total, sources = B.hits(rows, ev, 50)
        self.assertEqual((per[a['id']], per[n['id']], total, sources), (2, 1, 3, 2))


class ExportTests(unittest.TestCase):
    def setUp(self):
        db = sqlite3.connect(':memory:')
        for v, r in [('45.9.148.10', 'scanner'), ('185.220.0.0/16', 'tor'), ('2a00:1450::/32', 'v6'), ('10.0.0.5', 'internal'), ('127.0.0.1', 'me'), ('203.0.113.9', 'doc range'), ('bad.example.org', '=HYPERLINK("x")')]:
            B.add(db, v, r)
        self.rows = B.entries(db)

    def test_rule_formats_only_contain_public_ips_and_parsed_values(self):
        for fmt in ('txt', 'nginx', 'apache', 'iptables', 'ufw'):
            name, text, skipped = B.export(self.rows, fmt, now=0)
            self.assertEqual(skipped, 4, fmt)                                     # website, 10.x, 127.x and the documentation range
            for bad in ('10.0.0.5', '127.0.0.1', '203.0.113.9', 'bad.example.org', 'scanner', 'REVIEW BEFORE USE' if False else 'zzz'):
                self.assertNotIn(bad, text, f'{fmt} leaked {bad}')
            self.assertIn('45.9.148.10', text); self.assertIn('185.220.0.0/16', text); self.assertIn('REVIEW BEFORE USE', text)
        self.assertIn('deny 45.9.148.10;', B.export(self.rows, 'nginx')[1])
        self.assertIn('Require not ip 185.220.0.0/16', B.export(self.rows, 'apache')[1])
        t = B.export(self.rows, 'iptables')[1]; self.assertIn('iptables -A INPUT -s 45.9.148.10 -j DROP', t); self.assertIn('ip6tables -A INPUT -s 2a00:1450::/32 -j DROP', t)
        self.assertIn('ufw deny from 45.9.148.10 to any', B.export(self.rows, 'ufw')[1])

    def test_every_non_comment_line_is_a_rule_nothing_else(self):
        for fmt, ok in {'nginx': lambda l: l.startswith('deny ') and l.endswith(';'), 'iptables': lambda l: l.startswith(('iptables ', 'ip6tables ')) and l.endswith('-j DROP'),
                        'ufw': lambda l: l.startswith('ufw deny from '), 'txt': lambda l: l[0].isdigit() or l[0] in '0123456789abcdef'}.items():
            for line in B.export(self.rows, fmt)[1].splitlines():
                if line and not line.startswith('#'):
                    self.assertTrue(ok(line), f'{fmt}: {line!r}')

    def test_domains_and_csv(self):
        n, text, skipped = B.export(self.rows, 'domains'); self.assertIn('bad.example.org', text); self.assertNotIn('45.9.148.10', text); self.assertEqual(skipped, 6)
        _, text, _ = B.export(self.rows, 'csv'); rows = list(csv.reader(io.StringIO(text)))
        self.assertEqual(rows[0], ['value', 'kind', 'reason', 'added_utc']); self.assertEqual(len(rows), 8)
        self.assertTrue(any(r[2].startswith("'=HYPERLINK") for r in rows))       # spreadsheet formulas are neutralised

    def test_unknown_format(self):
        with self.assertRaises(ValueError):
            B.export(self.rows, 'powershell')


class RouteTests(unittest.TestCase):
    def setUp(self):
        import server
        self.server = server
        self.tmp = tempfile.mkdtemp()
        self.patch = mock.patch.object(server, 'HISTORY_DB', Path(self.tmp) / 'test.sqlite3'); self.patch.start()
        self.c = server.app.test_client()

    def tearDown(self):
        self.patch.stop()

    def test_add_list_hits_export_remove(self):
        r = self.c.post('/api/blocklist', json={'value': '45.9.148.10', 'reason': 'scanner'}); self.assertEqual(r.status_code, 201)
        self.assertEqual(self.c.post('/api/blocklist', json={'value': '45.9.148.10'}).status_code, 200)             # idempotent
        self.assertEqual(self.c.post('/api/blocklist', json={'value': 'nonsense!!'}).status_code, 400)
        self.assertEqual(self.c.post('/api/blocklist', data='x', content_type='text/plain').status_code, 415)
        import time
        now = time.time()
        self.server.ATTACK.events.append({'ip': '45.9.148.10', 'ts': now - 60, 'severity': 'high'}) if hasattr(self.server.ATTACK.events, 'append') else None
        d = self.c.get('/api/blocklist').get_json()
        self.assertEqual(d['counts'], {'total': 1, 'ip': 1, 'cidr': 0, 'domain': 0}); self.assertEqual(d['entries'][0]['hits_1h'], 1); self.assertEqual(d['hits']['requests_1h'], 1)
        self.assertEqual([f['key'] for f in d['formats']][:2], ['txt', 'nginx'])            # our order, not alphabetical
        self.assertTrue(d['entries'][0]['exportable']); self.assertIn('does not block', d['note'])
        e = self.c.get('/api/blocklist/export?format=nginx'); self.assertEqual(e.status_code, 200)
        self.assertIn('attachment', e.headers['Content-Disposition']); self.assertIn('deny 45.9.148.10;', e.get_data(as_text=True))
        self.assertEqual(self.c.get('/api/blocklist/export?format=nope').status_code, 400)
        self.assertEqual(self.c.delete(f"/api/blocklist/{d['entries'][0]['id']}").status_code, 200)
        self.assertEqual(self.c.delete('/api/blocklist/999').status_code, 404)
        self.server.ATTACK.events.clear()

    def test_real_database_is_not_touched(self):
        real = Path(self.server.__file__).with_name('webguard_history.sqlite3')
        self.assertNotEqual(self.server.HISTORY_DB, real)


if __name__ == '__main__':
    unittest.main()
