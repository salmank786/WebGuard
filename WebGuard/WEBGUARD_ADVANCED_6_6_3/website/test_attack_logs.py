# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import os, tempfile, unittest
import attack_logs as al

NOW = 1_800_000_000          # 2027-01-15 08:00:00 UTC
def stamp(offset=0):
    import time
    return time.strftime('%d/%b/%Y:%H:%M:%S +0000', time.gmtime(NOW + offset))

def line(ip='45.60.1.9', path='/', status=200, method='GET', ua='Mozilla/5.0', offset=0):
    return f'{ip} - - [{stamp(offset)}] "{method} {path} HTTP/1.1" {status} 512 "-" "{ua}"'


class ParseTests(unittest.TestCase):
    def test_combined_and_common(self):
        r = al.LineParser().parse(line(path='/a?b=1', status=404, ua='curl/8'))
        self.assertEqual((r['ip'], r['method'], r['path'], r['status'], r['ts'], r['ua']), ('45.60.1.9', 'GET', '/a?b=1', 404, NOW, 'curl/8'))
        common = '203.0.113.5 - - [15/Jan/2027:13:00:00 +0500] "POST /login HTTP/1.1" 401 10'
        r = al.LineParser().parse(common)
        self.assertEqual((r['method'], r['status'], r['ts']), ('POST', 401, NOW))        # +0500 converted to UTC
        self.assertIsNone(al.LineParser().parse('garbage line'))
        self.assertIsNone(al.LineParser().parse(''))
        self.assertEqual(al.LineParser().parse('1.2.3.4 - - [15/Jan/2027:08:00:00 +0000] "\\x16\\x03" 400 0')['status'], 400)      # binary junk request

    def test_iis_w3c(self):
        p = al.LineParser()
        self.assertIsNone(p.parse('#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status'))
        r = p.parse('2027-01-15 08:00:00 10.0.0.1 GET /index.php id=1+OR+1=1 443 - 45.60.1.7 sqlmap/1.7 200')
        self.assertEqual((r['ip'], r['path'], r['status'], r['ts'], r['ua']), ('45.60.1.7', '/index.php?id=1+OR+1=1', 200, NOW, 'sqlmap/1.7'))
        self.assertIsNone(al.LineParser().parse('2027-01-15 08:00:00 10.0.0.1 GET / - 80 - 1.2.3.4 UA 200'))      # no header seen


class ClassifyTests(unittest.TestCase):
    def types(self, path, ua=''):
        return {t for t, _ in al.classify({'path': path, 'ua': ua})}

    def test_rules(self):
        self.assertIn('sql_injection', self.types("/?id=1' OR 1=1--"))
        self.assertIn('sql_injection', self.types('/?q=1%20UNION%20SELECT%20password%20FROM%20users'))
        self.assertIn('xss', self.types('/?q=%3Cscript%3Ealert(1)%3C/script%3E'))
        self.assertIn('path_traversal', self.types('/download?f=..%2f..%2fetc%2fpasswd'))
        self.assertIn('command_injection', self.types('/?x=${jndi:ldap://a/b}'))
        self.assertIn('sensitive_file_probe', self.types('/.env'))
        self.assertIn('sensitive_file_probe', self.types('/.git/config'))
        self.assertIn('scanner_tool', self.types('/', 'Mozilla/5.00 (Nikto/2.1.6)'))

    def test_normal_traffic_is_not_flagged(self):
        for path in ('/', '/products?id=12&sort=price', '/blog/how-to-select-a-union-job', '/static/app.js', '/search?q=or+and', '/about'):
            self.assertEqual(self.types(path, 'Mozilla/5.0 (Windows NT 10.0) Chrome/120'), set(), path)


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, 'access.log')
        self.geo = al.GeoResolver(lambda ip: {'available': True, 'latitude': 10.0, 'longitude': 20.0, 'country': 'Testland', 'country_code': 'TL', 'city': 'X'}, sync=True)
        self.m = al.AttackMonitor(geo=self.geo, clock=lambda: NOW + 5)
        self.m.configure([{'path': self.path, 'label': 'shop'}], True)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, lines, mode='a'):
        with open(self.path, mode) as f:
            f.write('\n'.join(lines) + '\n')

    def test_detects_attacks_and_tails_only_new_lines(self):
        self.write([line(path='/'), line(ip='45.60.1.50', path="/?id=1' OR 1=1--", offset=1), line(path='/.env', offset=2, status=404)])
        self.assertEqual(self.m.poll(), 2)
        s = self.m.snapshot(now=NOW + 5)
        self.assertEqual((s['requests_seen'], s['last_hour'], s['unique_ips_hour']), (3, 2, 2))
        self.assertEqual({t['type'] for t in s['by_type']}, {'sql_injection', 'sensitive_file_probe'})
        self.assertEqual(self.m.poll(), 0)                                           # nothing new
        self.write([line(path='/wp-config.php', offset=3)])
        self.assertEqual(self.m.poll(), 1)
        s2 = self.m.snapshot(since=s['seq'], now=NOW + 5)
        self.assertEqual([e['path'] for e in s2['events']], ['/wp-config.php'])
        self.assertEqual(s2['geo']['45.60.1.9']['country'], 'Testland')
        self.assertEqual(s['by_site'], [{'site': 'shop', 'count': 2}])

    def test_incomplete_last_line_waits(self):
        with open(self.path, 'w') as f:
            f.write(line(path='/.env') + '\n' + line(path='/.git/config')[:40])
        self.assertEqual(self.m.poll(), 1)
        with open(self.path, 'a') as f:
            f.write(line(path='/.git/config')[40:] + '\n')
        self.assertEqual(self.m.poll(), 1)

    def test_rotation_restarts_reading(self):
        self.write([line(path='/.env'), line(path='/.env', offset=1), line(path='/.env', offset=2)])
        self.assertEqual(self.m.poll(), 3)
        self.write([line(path='/.git/config', offset=9)], mode='w')                 # truncated, new content
        self.assertEqual(self.m.poll(), 1)

    def test_brute_force_and_directory_scan_aggregate(self):
        self.write([line(ip='45.60.1.77', path='/wp-login.php', method='POST', status=200, offset=i) for i in range(10)])
        self.m.poll()
        types = [t for e in self.m.snapshot(now=NOW + 5)['events'] for t in e['types']]
        self.assertEqual(types.count('brute_force'), 1)                              # one event per window, not per request
        self.write([line(ip='45.60.1.88', path=f'/page{i}', status=404, offset=20 + i) for i in range(20)])
        self.m.poll()
        self.assertEqual(sum('directory_scan' in e['types'] for e in self.m.snapshot(now=NOW + 5)['events']), 1)

    def test_few_failed_logins_are_not_brute_force(self):
        self.write([line(path='/login', method='POST', status=401, offset=i * 30) for i in range(5)])
        self.m.poll()
        self.assertEqual(self.m.snapshot(now=NOW + 200)['last_hour'], 0)

    def test_old_lines_are_marked_replay(self):
        self.write([line(path='/.env', offset=-3000), line(path='/.env', offset=2)])
        self.m.poll()
        self.assertEqual([e['replay'] for e in self.m.snapshot(now=NOW + 5)['events']], [True, False])

    def test_private_ip_not_geolocated_and_missing_file_reported(self):
        self.write([line(ip='10.1.2.3', path='/.env')])
        self.m.poll()
        self.assertEqual(self.m.snapshot(now=NOW + 5)['geo'], {})
        self.m.configure([{'path': os.path.join(self.tmp.name, 'nope.log'), 'label': 'x'}], True)
        self.m.poll()
        self.assertIn('No readable', self.m.snapshot()['sources'][0]['error'])

    def test_disabled_does_nothing(self):
        self.write([line(path='/.env')])
        self.m.configure([{'path': self.path, 'label': 's'}], False)
        self.assertEqual(self.m.poll(), 0)


class SourceTests(unittest.TestCase):
    def test_validation_and_expansion(self):
        with tempfile.TemporaryDirectory() as d:
            for n in ('a.log', 'b.log.1', 'c.txt', 'secret.pem'):
                with open(os.path.join(d, n), 'w') as fh:
                    fh.write('x\n')
            self.assertEqual(sorted(os.path.basename(f) for f in al.expand_source(d)), ['a.log', 'b.log.1', 'c.txt'])
            self.assertEqual(len(al.expand_source(os.path.join(d, '*.txt'))), 1)
            self.assertEqual(al.expand_source(os.path.join(d, 'secret.pem')), [])
            with self.assertRaises(ValueError):
                al.validate_sources([{'path': os.path.join(d, 'secret.pem')}])
            self.assertEqual(al.validate_sources([{'path': os.path.join(d, 'a.log'), 'label': ' shop '}])[0]['label'], 'shop')
        for bad in ('x', [{'path': ''}], [{'path': 'a'}] * 11):
            with self.assertRaises(ValueError):
                al.validate_sources(bad)


if __name__ == '__main__':
    unittest.main()
