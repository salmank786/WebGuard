# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Route tests: attack-log items in the queue, the insights endpoint and workflow/verify behaviour (temporary database)."""
import json, sqlite3, sys, tempfile, time, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, '.')
import server
import attack_logs


def event(path, status, types, ip='1.2.3.4', site='shop', ago=30):
    return {'seq': 1, 'ts': time.time() - ago, 'ip': ip, 'site': site, 'method': 'GET', 'path': path, 'status': status,
            'types': types, 'severity': 'high', 'ua': '', 'replay': False}


class AttackRouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.patches = [mock.patch.object(server, 'HISTORY_DB', d / 'h.sqlite3'), mock.patch.object(server, 'BACKUP_DIR', d / 'backups')]
        for p in self.patches:
            p.start()
        self.monitor = server.monitor_mod.Monitor(server.HISTORY_DB)
        self.attack = attack_logs.AttackMonitor()
        for name, obj in (('MONITOR', self.monitor), ('ATTACK', self.attack)):
            self.patches.append(mock.patch.object(server, name, obj))
            self.patches[-1].start()
        server.init_history()
        scan = {'base_url': 'https://shop.example.org', 'started_utc': '2026-11-28T10:00:00Z', 'pages': [{'url': '/', 'security_headers': {k: True for k in 'abcde'}}], 'orphan_candidates': [{'url': 'https://shop.example.org/old-promo/2019.html'}],
                'findings': [{'url': 'https://shop.example.org/search', 'type': 'Reflected input indicator', 'risk_level': 'Moderate Risk'}], 'risk': {'overall': 'Moderate Risk'}, 'summary': {}}
        with sqlite3.connect(server.HISTORY_DB) as db:
            db.execute("INSERT INTO scans VALUES ('s1',?,?,?,?,?,?,?,?)", (scan['started_utc'], scan['base_url'], 'fast', 0, 1, 1, 1.0, json.dumps(scan)))
        self.c = server.app.test_client()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def test_empty_state(self):
        d = self.c.get('/api/attack-insights').get_json()
        self.assertEqual((d['closer_look'], d['matches'], d['events_in_memory']), ([], [], 0))
        self.assertEqual([i for i in self.c.get('/api/incidents/queue').get_json()['items'] if i['source'] == 'attack-log'], [])

    def test_insights_and_queue_items(self):
        self.attack.events.extend([event("/products?id=1' OR 1=1--", 200, ['sql_injection']), event('/.env', 200, ['sensitive_file_probe'], ip='5.6.7.8'),
                                   event('/search?q=<script>', 200, ['xss']), event('/blocked', 403, ['sql_injection'])])
        d = self.c.get('/api/attack-insights').get_json()
        self.assertEqual(len(d['closer_look']), 3)
        self.assertEqual([(m['kind'], m['path'], m['match']) for m in d['matches']], [('finding', '/search', 'label')])
        q = self.c.get('/api/incidents/queue').get_json()
        atk = {i['title']: i for i in q['items'] if i['source'] == 'attack-log'}
        self.assertEqual(set(atk), {'Attack requests received a normal response', 'Sensitive paths returned content'})
        top = atk['Attack requests received a normal response']
        self.assertEqual((top['site'], top['count'], top['status']), ('shop.example.org', 2, 'open'))
        self.assertGreaterEqual(top['score'], 80)                     # base 70 + scan match and/or corroboration

    def test_workflow_and_verify_rules_for_attack_items(self):
        self.attack.events.append(event('/a', 200, ['sql_injection']))
        key = [i['key'] for i in self.c.get('/api/incidents/queue').get_json()['items'] if i['source'] == 'attack-log'][0]
        self.assertEqual(self.c.post('/api/incidents/status', json={'key': key, 'status': 'resolved'}).status_code, 200)
        item = [i for i in self.c.get('/api/incidents/queue').get_json()['items'] if i['key'] == key][0]
        self.assertEqual((item['status'], item['still_detected']), ('resolved', True))     # events are still in the logs
        r = self.c.post('/api/incidents/verify', json={'key': key})
        self.assertEqual(r.status_code, 400)
        self.assertIn('monitor', r.get_json()['error'].lower())

    def test_attack_items_raise_site_grade_deductions(self):
        base = {g['site']: g for g in self.c.get('/api/health-grades').get_json()['sites']}['shop.example.org']['score']
        self.attack.events.append(event('/a', 200, ['sql_injection']))
        after = {g['site']: g for g in self.c.get('/api/health-grades').get_json()['sites']}['shop.example.org']['score']
        self.assertLess(after, base)

    def test_queue_survives_bad_attack_data(self):
        self.attack.events.append({'seq': 1})          # malformed event must not break the queue
        self.assertEqual(self.c.get('/api/incidents/queue').status_code, 200)


if __name__ == '__main__':
    unittest.main()
