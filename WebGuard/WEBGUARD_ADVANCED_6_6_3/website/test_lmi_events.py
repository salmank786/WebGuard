# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Tests for WebGuard 6.2.0 Live Motion Intelligence. Uses fake sources and a fake clock: no network, no random data."""
import unittest
import lmi_events as L


class Clock:
    def __init__(self, t=1_800_000_000.0): self.t = t
    def __call__(self): return self.t


class BusTests(unittest.TestCase):
    def setUp(self):
        self.c = Clock(); self.bus = L.EventBus(clock=self.c)

    def test_unique_ids_and_new_kind(self):
        a, k1 = self.bus.publish('x', 'high', 'A', 'd', 's', 't', key='k1')
        b, k2 = self.bus.publish('x', 'high', 'B', 'd', 's', 't', key='k2')
        self.assertNotEqual(a['event_id'], b['event_id'])
        self.assertTrue(a['event_id'].startswith('WG-') and (k1, k2) == ('new', 'new'))

    def test_duplicates_group_inside_window(self):
        a, _ = self.bus.publish('x', 'low', 'A', 'd', 's', 't', key='k')
        self.c.t += 60
        b, kind = self.bus.publish('x', 'high', 'A', 'd2', 's', 't', key='k')
        self.assertEqual((kind, b['event_id'], b['count'], b['severity']), ('repeat', a['event_id'], 2, 'high'))
        self.assertEqual(len(self.bus.recent()), 1)

    def test_new_event_after_window_or_resolve(self):
        a, _ = self.bus.publish('x', 'low', 'A', 'd', 's', 't', key='k')
        self.c.t += 1000
        b, kind = self.bus.publish('x', 'low', 'A', 'd', 's', 't', key='k')
        self.assertEqual(kind, 'new'); self.assertNotEqual(a['event_id'], b['event_id'])
        self.bus.set_status(b['event_id'], 'resolved')
        _, kind = self.bus.publish('x', 'low', 'A', 'd', 's', 't', key='k')
        self.assertEqual(kind, 'new')

    def test_status_and_stats_separate_resolved_from_new(self):
        a, _ = self.bus.publish('x', 'critical', 'A', 'd', 's', 't', category='critical_threat', key='a')
        self.bus.publish('x', 'high', 'B', 'd', 's', 't', key='b')
        self.assertEqual(self.bus.stats()['active_threats'], 2)
        self.assertEqual(self.bus.stats()['unacknowledged_critical'], 1)
        self.bus.set_status(a['event_id'], 'acknowledged')
        self.assertEqual(self.bus.stats()['unacknowledged_critical'], 0)
        self.bus.set_status(a['event_id'], 'resolved')
        s = self.bus.stats()
        self.assertEqual((s['active_threats'], s['resolved_24h'], s['new_1h']), (1, 1, 2))
        with self.assertRaises(ValueError): self.bus.set_status(a['event_id'], 'bogus')
        self.assertIsNone(self.bus.set_status('WG-0-0', 'open'))

    def test_changes_since_and_filters(self):
        self.bus.publish('x', 'high', 'Login probe', 'd', 's', 'site', key='a')
        seq0 = self.bus.seq
        self.bus.publish('x', 'low', 'Other', 'd', 's', 'site', key='b')
        _, ch = self.bus.changes_since(seq0)
        self.assertEqual([c['kind'] for c in ch], ['new'])
        self.assertEqual(len(self.bus.recent(severity='high')), 1)
        self.assertEqual(self.bus.recent(query='login')[0]['title'], 'Login probe')

    def test_timeline_counts_real_occurrences(self):
        for _ in range(3): self.bus.publish('x', 'high', 'A', 'd', 's', 't', key='k')
        tl = self.bus.timeline('15m')
        self.assertEqual(sum(b['high'] for b in tl['buckets']), 3)

    def test_csv_blocks_formula_injection(self):
        e, _ = self.bus.publish('x', 'low', '=HYPERLINK("x")', '+cmd', 's', '@t', key='k')
        out = self.bus.export_csv([e])
        self.assertIn("'=HYPERLINK", out); self.assertIn("'+cmd", out)


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.c = Clock(); self.bus = L.EventBus(clock=self.c)
        self.mon = {'targets': [{'id': 1, 'url': 'https://a.test', 'state': 'ok', 'status': 200, 'latency_ms': 90, 'tls_days': 80, 'uptime_24h': 100}],
                    'active_alerts': []}
        self.atk = {'seq': 0, 'events': [], 'geo': {}, 'last_5_min': 0, 'last_hour': 0}
        self.scan = {'active': False}
        self.src = dict(monitor=lambda: self.mon, attack=lambda since=0: self.atk, scan=lambda: self.scan,
                        queue=lambda: {'high': 1, 'medium': 2, 'low': 3, 'total': 6}, grades=lambda: [90, 100, None],
                        scans=lambda: 4, blocked=lambda: 2)
        self.col = L.Collector(self.bus, self.src, clock=self.c)

    def test_metrics_come_from_sources(self):
        self.col.poll(); m = self.col.metrics()
        self.assertEqual((m['total_websites'], m['online_services'], m['security_score'], m['scans_completed'], m['blocked_ips']), (1, 1, 95, 4, 2))
        self.assertEqual((m['vuln_high'], m['vuln_medium'], m['vuln_low']), (1, 2, 3))
        self.assertEqual(self.bus.recent(), [])  # nothing changed, so no events and no invented activity

    def test_offline_then_recovery(self):
        self.col.poll()
        self.mon['active_alerts'] = [{'id': 7, 'key': 'down', 'severity': 'high', 'title': 'Site down', 'detail': 'timeout', 'url': 'https://a.test'}]
        self.mon['targets'][0]['state'] = 'down'
        self.col.poll()
        ev = self.bus.recent()
        self.assertEqual((len(ev), ev[0]['category'], ev[0]['status']), (1, 'website_monitoring', 'open'))
        self.mon['active_alerts'] = []; self.mon['targets'][0]['state'] = 'ok'
        self.col.poll()
        ev = self.bus.recent(limit=10)
        self.assertEqual({e['status'] for e in ev if e['event_type'] == 'monitor_incident'}, {'resolved'})
        self.assertTrue(any(e['event_type'] == 'website_recovered' for e in ev))

    def test_ssl_expiry_and_clear(self):
        self.mon['targets'][0]['tls_days'] = 5; self.col.poll()
        e = self.bus.recent()[0]; self.assertEqual((e['category'], e['severity']), ('ssl_monitoring', 'high'))
        self.mon['targets'][0]['tls_days'] = 90; self.col.poll()
        self.assertEqual(self.bus.recent()[0]['status'], 'resolved')

    def test_attack_events_group_and_spike(self):
        ev = {'seq': 1, 'ip': '203.0.113.9', 'site': 'a.test', 'types': ['sqli'], 'severity': 'high', 'ts': self.c.t - 30}
        self.atk.update(seq=2, events=[ev, dict(ev, seq=2)], last_5_min=2, last_hour=2)
        self.col.poll()
        got = self.bus.recent()
        self.assertEqual((len(got), got[0]['count']), (1, 2))
        self.atk.update(seq=3, events=[], last_5_min=40, last_hour=60); self.col.poll()
        self.assertTrue(any(e['event_type'] == 'threat_spike' for e in self.bus.recent()))

    def test_scan_completion_and_source_failure(self):
        self.scan = {'active': True}; self.col.poll()
        self.scan = {'active': False, 'base_url': 'https://a.test', 'pages_attempted': 5, 'security_findings': 1}; self.col.poll()
        self.assertTrue(any(e['event_type'] == 'scan_completed' for e in self.bus.recent()))
        def boom(): raise RuntimeError('x')
        self.src['monitor'] = boom
        self.col.poll(); self.col.poll()
        self.assertTrue(any(e['category'] == 'system_monitoring' for e in self.bus.recent()))

    def test_high_findings_change_creates_events(self):
        self.col.poll()
        self.src['queue'] = lambda: {'high': 3, 'medium': 0, 'low': 0, 'total': 3}
        self.c.t += 31; self.col.poll()
        self.assertTrue(any(e['event_type'] == 'findings_increased' for e in self.bus.recent()))


if __name__ == '__main__':
    unittest.main()
