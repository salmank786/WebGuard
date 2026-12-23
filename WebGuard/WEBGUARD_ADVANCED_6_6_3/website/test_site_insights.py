# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest
from datetime import datetime, timezone
from site_insights import build_timeline, expiry_calendar, weekly_report, render_report_html

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
HOSTS = {1: 'shop.example.org', 2: 'blog.example.org'}


def inc(tid, key, events, sev='high', title='t'):
    return {'id': tid * 10, 'target_id': tid, 'key': key, 'severity': sev, 'title': title, 'events': events}


def scan(ts, missing=(), risk='Low'):
    hdr = {h: (h not in missing) for h in ('csp', 'hsts')}
    return {'started_utc': ts, 'risk': {'overall': risk}, 'summary': {'pages': 1},
            'pages': [{'url': 'https://shop.example.org/', 'status': 200, 'security_headers': hdr}], 'findings': [], 'orphan_candidates': []}


class TimelineTests(unittest.TestCase):
    def test_merges_sources_newest_first_and_filters_site(self):
        incidents = [inc(1, 'dns_changed', [{'ts_utc': '2026-11-20T10:00:00Z', 'kind': 'opened', 'detail': 'a -> b'}]),
                     inc(1, 'tls_changed', [{'ts_utc': '2026-11-22T10:00:00Z', 'kind': 'opened', 'detail': 'new fingerprint'},
                                            {'ts_utc': '2026-11-23T10:00:00Z', 'kind': 'recovered', 'detail': 'cleared'}]),
                     inc(2, 'down', [{'ts_utc': '2026-11-21T10:00:00Z', 'kind': 'opened', 'detail': 'other site'}])]
        scans = [scan('2026-11-24T08:00:00Z'), scan('2026-11-25T08:00:00Z', missing=('csp',), risk='Moderate')]
        wf = {'monitor|shop.example.org|DNS records changed': {'resolved_utc': '2026-11-26T09:00:00Z'},
              'monitor|blog.example.org|x': {'resolved_utc': '2026-11-26T09:00:00Z'}}
        t = build_timeline('shop.example.org', incidents, HOSTS, scans, wf)
        labels = [e['label'] for e in t]
        self.assertEqual(t, sorted(t, key=lambda e: e['ts'], reverse=True))
        self.assertIn('DNS change', labels)
        self.assertIn('Certificate renewed or replaced', labels)
        self.assertIn('Security headers lost between scans', labels)
        self.assertIn('Item marked resolved', labels)
        self.assertNotIn('Outage', labels)
        self.assertEqual(sum(1 for e in t if e['label'] == 'Item marked resolved'), 1)

    def test_empty_and_bad_timestamps(self):
        self.assertEqual(build_timeline('x', [], {}, [], {}), [])
        bad = [inc(1, 'down', [{'ts_utc': 'not a date', 'kind': 'opened'}])]
        self.assertEqual(build_timeline('shop.example.org', bad, HOSTS, [], {}), [])


class ExpiryTests(unittest.TestCase):
    def test_buckets_and_window(self):
        targets = [{'url': 'https://a.example', 'tls_days': 5, 'last_check_utc': '2026-11-28T11:00:00Z'},
                   {'url': 'https://b.example', 'tls_days': -3, 'last_check_utc': '2026-11-28T11:00:00Z'},
                   {'url': 'https://c.example', 'tls_days': 200, 'last_check_utc': '2026-11-28T11:00:00Z'},
                   {'url': 'https://d.example', 'tls_days': 45, 'last_check_utc': '2026-11-28T11:00:00Z'},
                   {'url': 'https://e.example', 'tls_days': None, 'last_check_utc': None},
                   {'url': 'http://f.example', 'tls_days': None, 'last_check_utc': None}]
        cal = expiry_calendar(targets, NOW)
        self.assertEqual([i['url'] for i in cal['items']], ['https://b.example', 'https://a.example', 'https://d.example'])
        self.assertEqual(cal['counts']['expired'], 1)
        self.assertEqual(cal['counts']['7 days'], 1)
        self.assertEqual(cal['counts']['60 days'], 1)
        self.assertEqual(cal['beyond_window'], 1)
        self.assertEqual(cal['no_reading'], ['https://e.example'])


class ReportTests(unittest.TestCase):
    def test_numbers_and_escaping(self):
        grades = [{'site': 'shop.example.org', 'grade': 'B', 'score': 85}, {'site': '<b>x</b>', 'grade': 'C', 'score': 70}]
        items = [{'site': 'shop.example.org', 'title': '<script>alert(1)</script>', 'severity': 'High', 'score': 80, 'since': '2026-11-10T00:00:00Z'},
                 {'site': 'blog.example.org', 'title': 'newer', 'severity': 'Low', 'score': 20, 'since': '2026-11-27T00:00:00Z'}]
        incidents = [{'opened_utc': '2026-11-27T00:00:00Z', 'resolved_utc': None}, {'opened_utc': '2026-10-01T00:00:00Z', 'resolved_utc': '2026-11-26T00:00:00Z'}]
        r = weekly_report(NOW, grades, {'shop.example.org': 90}, [scan('2026-11-26T00:00:00Z'), scan('2026-10-01T00:00:00Z')],
                          incidents, HOSTS, items, {}, {'items': []})
        self.assertEqual(r['sites'][0]['direction'], 'worse')
        self.assertEqual(r['sites'][1]['direction'], 'no earlier data')
        self.assertEqual(r['scans_this_week'], 1)
        self.assertEqual((r['incidents_opened'], r['incidents_cleared']), (1, 1))
        self.assertEqual(r['oldest_open']['days_open'], 18.5)
        html = render_report_html(r)
        self.assertNotIn('<script>alert', html)
        self.assertIn('&lt;script&gt;', html)



class ChangesSinceTests(unittest.TestCase):
    def test_summary_counts_and_filters_by_time(self):
        from datetime import datetime, timezone
        from site_insights import changes_since
        since = datetime(2026, 11, 27, 18, 0, tzinfo=timezone.utc)
        ev = [{'ts': '2026-11-27T17:00:00Z', 'kind': 'outage', 'label': 'Outage', 'severity': 'high', 'site': 'a'},       # before
              {'ts': '2026-11-28T01:00:00Z', 'kind': 'outage', 'label': 'Outage', 'severity': 'high', 'site': 'a'},
              {'ts': '2026-11-28T02:00:00Z', 'kind': 'recovered', 'label': 'Outage cleared', 'severity': None, 'site': 'a'},
              {'ts': '2026-11-28T03:00:00Z', 'kind': 'workflow', 'label': 'Item marked resolved', 'severity': None, 'site': 'b'},
              {'ts': '2026-11-28T04:00:00Z', 'kind': 'scan', 'label': 'Scan completed', 'severity': None, 'site': 'b'}]
        r = changes_since(ev, [{'site': 'b', 'before': 'B', 'after': 'C'}, {'site': 'a', 'before': 'C', 'after': 'B'}], since)
        self.assertEqual((r['new_problems'], r['cleared'], r['items_resolved'], r['scans']), (1, 1, 1, 1))
        self.assertEqual((len(r['grades_worse']), len(r['grades_better'])), (1, 1))
        self.assertFalse(r['quiet'])
        self.assertEqual([e['kind'] for e in r['events']], ['workflow', 'recovered', 'outage'])      # newest first, no scans

    def test_quiet_when_nothing_new(self):
        from datetime import datetime, timezone
        from site_insights import changes_since
        r = changes_since([], [], datetime(2026, 11, 28, tzinfo=timezone.utc))
        self.assertTrue(r['quiet'])

if __name__ == '__main__':
    unittest.main()
