# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import json
import os
import tempfile
import unittest
import attack_logs as al


class UniversalLogAdapterTests(unittest.TestCase):
    def test_cloudflare_logpush_json(self):
        row = {
            'ClientIP': '198.51.100.44',
            'EdgeStartTimestamp': '2026-12-02T01:00:00Z',
            'ClientRequestMethod': 'GET',
            'ClientRequestURI': '/.env',
            'EdgeResponseStatus': 404,
            'ClientRequestUserAgent': 'Mozilla/5.0'
        }
        rec = al.LineParser().parse(json.dumps(row))
        self.assertEqual(rec['ip'], '198.51.100.44')
        self.assertEqual(rec['method'], 'GET')
        self.assertEqual(rec['path'], '/.env')
        self.assertEqual(rec['status'], 404)
        self.assertIn('sensitive_file_probe', {x[0] for x in al.classify(rec)})

    def test_custom_json_aliases_and_epoch_ms(self):
        row = {'source_ip': '198.51.100.8', 'timestamp': 1_796_000_000_000,
               'request_method': 'POST', 'request_uri': '/login', 'status_code': 401,
               'user_agent': 'custom-client'}
        rec = al.LineParser().parse(json.dumps(row))
        self.assertEqual(rec['ip'], row['source_ip'])
        self.assertEqual(rec['method'], 'POST')
        self.assertEqual(rec['path'], '/login')
        self.assertEqual(rec['status'], 401)
        self.assertEqual(rec['ua'], 'custom-client')

    def test_format_detection(self):
        with tempfile.TemporaryDirectory() as td:
            cf = os.path.join(td, 'cloudflare.jsonl')
            with open(cf, 'w', encoding='utf-8') as f:
                f.write(json.dumps({'ClientIP':'198.51.100.1','EdgeStartTimestamp':'2026-12-02T00:00:00Z','ClientRequestURI':'/'})+'\n')
            self.assertEqual(al.detect_log_format(cf), 'Cloudflare Logpush JSON')
            iis = os.path.join(td, 'u_ex.log')
            with open(iis, 'w', encoding='utf-8') as f:
                f.write('#Fields: date time c-ip cs-uri-stem sc-status\n')
            self.assertEqual(al.detect_log_format(iis), 'IIS W3C')
            apache = os.path.join(td, 'access.log')
            with open(apache, 'w', encoding='utf-8') as f:
                f.write('198.51.100.1 - - [02/Dec/2026:01:00:00 +0000] "GET / HTTP/1.1" 200 12\n')
            self.assertEqual(al.detect_log_format(apache), 'Apache/Nginx combined')
            files = al.expand_source(td)
            self.assertIn(cf, files)

    def test_cloudflare_logpush_flows_through_existing_attack_monitor(self):
        import time
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, 'cloudflare.jsonl')
            row = {'ClientIP': '198.51.100.77', 'EdgeStartTimestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                   'ClientRequestMethod': 'GET', 'ClientRequestURI': '/.env', 'EdgeResponseStatus': 404,
                   'ClientRequestUserAgent': 'Mozilla/5.0'}
            with open(path, 'w', encoding='utf-8') as f:
                f.write(json.dumps(row) + '\n')
            monitor = al.AttackMonitor()
            monitor.configure([{'path': path, 'label': 'cloudflare-site'}], True)
            self.assertEqual(monitor.poll(), 1)
            snap = monitor.snapshot()
            self.assertEqual(snap['requests_seen'], 1)
            self.assertEqual(snap['events'][0]['site'], 'cloudflare-site')
            self.assertIn('sensitive_file_probe', snap['events'][0]['types'])
            self.assertIn('Cloudflare Logpush JSON', monitor.status[path]['formats'])

    def test_bad_json_is_ignored(self):
        self.assertIsNone(al.LineParser().parse('{not-json'))
        self.assertIsNone(al.LineParser().parse(json.dumps({'ip':'198.51.100.1','path':'/'})))


if __name__ == '__main__':
    unittest.main()
