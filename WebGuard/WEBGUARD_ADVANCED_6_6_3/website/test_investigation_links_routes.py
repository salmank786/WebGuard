# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Route tests: investigation findings in the queue, Verify fix, self-test and attacker profiles (temporary database, no network)."""
import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, '.')
import server
import attack_logs
from investigation import store as inv_store


def res(module, findings=(), status='ok', errors=()):
    return {'module': module, 'title': module, 'status': status, 'summary': '', 'errors': list(errors), 'data': {},
            'findings': [{'severity': s, 'title': t, 'detail': t + ' detail'} for s, t in findings]}


def make_case(module_results, target='shop.example.org', kind='domain', authorized=False):
    return {'target': {'input': target, 'kind': kind, 'value': target}, 'started_utc': '2026-12-02T10:00:00Z', 'finished_utc': '2026-12-02T10:00:05Z',
            'authorized': authorized, 'results': module_results,
            'summary': {'findings': sum(len(r['findings']) for r in module_results), 'highest_severity': 'medium', 'by_severity': {}, 'modules_run': 1, 'modules_skipped': 0, 'modules_failed': 0}}


def event(ip, path='/a', status=403, types=('sql_injection',), ago=30):
    return {'seq': 1, 'ts': time.time() - ago, 'ip': ip, 'site': 'shop', 'method': 'GET', 'path': path, 'status': status,
            'types': list(types), 'severity': 'high', 'ua': 'curl/8', 'replay': False}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.monitor = server.monitor_mod.Monitor(d / 'h.sqlite3')
        self.attack = attack_logs.AttackMonitor()
        self.patches = [mock.patch.object(server, 'HISTORY_DB', d / 'h.sqlite3'), mock.patch.object(server, 'BACKUP_DIR', d / 'backups'),
                        mock.patch.object(server, 'MONITOR', self.monitor), mock.patch.object(server, 'ATTACK', self.attack),
                        mock.patch.object(server, 'make_investigation_context', lambda: object())]
        for p in self.patches:
            p.start()
        server.init_history()
        server._INV_CASE_CACHE.clear()
        self.c = server.app.test_client()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.tmp.cleanup()

    def save(self, case):
        return inv_store.save_case(server.HISTORY_DB, case)['case_id']

    def queue(self):
        return self.c.get('/api/incidents/queue').get_json()['items']


class QueueAndVerifyTests(Base):
    def test_findings_reach_queue_and_ip_cases_do_not(self):
        cid = self.save(make_case([res('email', [('medium', 'No DMARC record'), ('info', 'No MTA-STS policy')]), res('threat', [('high', 'x is listed in a threat feed')])]))
        self.save(make_case([res('ip_asn', [('low', 'No announced route found')])], target='8.8.8.8', kind='ip'))
        inv = [i for i in self.queue() if i['source'] == 'investigation']
        self.assertEqual([(i['title'], i['score'], i['site']) for i in inv], [('No DMARC record', 45, 'shop.example.org')])
        self.assertEqual(inv[0]['ref']['case_id'], cid)
        again = [i for i in self.queue() if i['source'] == 'investigation']                      # cached parse, same result
        self.assertEqual(len(again), 1)

    def test_workflow_applies_to_investigation_items(self):
        self.save(make_case([res('email', [('medium', 'No DMARC record')])]))
        key = [i['key'] for i in self.queue() if i['source'] == 'investigation'][0]
        self.assertEqual(self.c.post('/api/incidents/status', json={'key': key, 'status': 'assigned'}).status_code, 200)
        item = [i for i in self.queue() if i['key'] == key][0]
        self.assertEqual(item['status'], 'assigned')

    def verify(self, rerun_results):
        key = [i['key'] for i in self.queue() if i['source'] == 'investigation'][0]
        with mock.patch.object(server, 'inv_investigate', lambda target, ctx, modules, authorized=False: dict(make_case(rerun_results, authorized=authorized), summary=make_case(rerun_results)['summary'])):
            return key, self.c.post('/api/incidents/verify', json={'key': key})

    def test_verify_fixed_removes_item_and_closes_workflow(self):
        self.save(make_case([res('email', [('medium', 'No DMARC record')])]))
        key, r = self.verify([res('email', [])])
        self.assertEqual((r.status_code, r.get_json()['result']), (200, 'verified_fixed'))
        self.assertEqual([i for i in self.queue() if i['source'] == 'investigation'], [])
        with sqlite3.connect(server.HISTORY_DB) as db:
            row = db.execute('SELECT status, verify_result FROM incident_workflow WHERE item_key=?', (key,)).fetchone()
        self.assertEqual(row, ('closed', 'verified_fixed'))

    def test_verify_still_detected_and_inconclusive_keep_item(self):
        self.save(make_case([res('email', [('medium', 'No DMARC record')])]))
        _, r = self.verify([res('email', [('medium', 'No DMARC record')])])
        self.assertEqual(r.get_json()['result'], 'still_detected')
        _, r2 = self.verify([res('email', [], status='partial', errors=['DoH down'])])
        self.assertEqual(r2.get_json()['result'], 'inconclusive')
        items = [i for i in self.queue() if i['source'] == 'investigation']
        self.assertEqual(len(items), 1)                              # a failed re-run must not erase the finding
        self.assertEqual(items[0]['verify_result'], 'inconclusive')

    def test_verify_uses_original_authorisation_and_blocks_other_sources(self):
        self.save(make_case([res('tls', [('medium', 'HTTPS not reachable on port 443')])], authorized=True))
        seen = {}
        key = [i['key'] for i in self.queue() if i['source'] == 'investigation'][0]
        def fake(target, ctx, modules, authorized=False):
            seen.update(modules=modules, authorized=authorized)
            return make_case([res('tls', [])], authorized=authorized)
        with mock.patch.object(server, 'inv_investigate', fake):
            self.c.post('/api/incidents/verify', json={'key': key})
        self.assertEqual((seen['modules'], seen['authorized']), ({'tls'}, True))
        self.assertEqual(self.c.post('/api/incidents/verify', json={'key': 'nope'}).status_code, 404)


class SelfTestRouteTests(Base):
    def test_selftest_route(self):
        fake = {'checked_utc': 'x', 'results': [{'id': 'doh', 'status': 'working'}], 'summary': {'working': 1}}
        with mock.patch.object(server, 'inv_run_selftest', lambda ctx: fake):
            r = self.c.post('/api/investigation/selftest')
        self.assertEqual((r.status_code, r.get_json()['summary']['working']), (200, 1))

    def test_selftest_busy(self):
        server._SELFTEST_LOCK.acquire()
        try:
            self.assertEqual(self.c.post('/api/investigation/selftest').status_code, 429)
        finally:
            server._SELFTEST_LOCK.release()


class AttackerProfileRouteTests(Base):
    def setUp(self):
        super().setUp()
        self.attack.events.extend([event('8.8.8.8'), event('8.8.8.8', '/s', 200, ('xss',)), event('8.8.4.4'), event('9.9.9.9'), event('192.168.1.9')])

    def lookup(self, ip, asn, name):
        rows = [{'module': 'ip_asn', 'data': {'ips': [{'ip': ip, 'asns': [asn], 'as_names': {asn: name}, 'prefix': ip + '/24', 'country': 'US'}]}, 'errors': [], 'findings': []},
                {'module': 'geo', 'data': {'locations': [{'country': 'United States', 'city': 'X'}]}, 'findings': []}]
        return lambda target, ctx, modules, authorized=False: make_case(rows, target=ip, kind='ip')

    def test_only_observed_public_ips(self):
        self.assertEqual(self.c.get('/api/attacker-profile?ip=192.168.1.9').status_code, 400)
        self.assertEqual(self.c.get('/api/attacker-profile?ip=1.2.3.4').status_code, 404)
        self.assertEqual(self.c.get('/api/attacker-profile?ip=junk').status_code, 400)
        d = self.c.get('/api/attacker-profile?ip=8.8.8.8').get_json()
        self.assertEqual((d['summary']['requests'], d['summary']['payload_got_2xx'], d['network']), (2, True, None))

    def test_investigate_is_passive_saved_and_cached(self):
        seen = {}
        def fake(target, ctx, modules, authorized=False):
            seen.update(modules=modules, authorized=authorized)
            return self.lookup('8.8.8.8', 15169, 'GOOGLE')(target, ctx, modules)
        with mock.patch.object(server, 'inv_investigate', fake):
            r = self.c.post('/api/attacker-profile/investigate', json={'ip': '8.8.8.8'})
        d = r.get_json()
        self.assertEqual((r.status_code, seen['modules'], seen['authorized']), (200, {'ip_asn', 'geo', 'threat'}, False))
        self.assertEqual((d['network']['asn'], d['network']['as_name']), (15169, 'GOOGLE'))
        self.assertTrue(d['case_id'])
        self.assertEqual(self.c.get('/api/attacker-profile?ip=8.8.8.8').get_json()['network']['asn'], 15169)     # cached
        self.assertEqual(self.c.post('/api/attacker-profile/investigate', data='x').status_code, 415)
        self.assertEqual(self.c.post('/api/attacker-profile/investigate', json={'ip': '10.0.0.1'}).status_code, 400)

    def test_single_lookup_failure_is_a_clear_error_not_a_crash(self):
        def boom(target, ctx, modules, authorized=False):
            raise RuntimeError('dns exploded')
        with mock.patch.object(server, 'inv_investigate', boom):
            r = self.c.post('/api/attacker-profile/investigate', json={'ip': '8.8.8.8'})
        self.assertEqual(r.status_code, 502)
        self.assertIn('failed lookup', r.get_json()['error'])
        self.assertIsNone(self.c.get('/api/attacker-profile?ip=8.8.8.8').get_json()['network'])      # nothing cached on failure

    def test_bulk_networks_group_and_report_failures(self):
        def fake(target, ctx, modules, authorized=False):
            if target.value == '9.9.9.9':
                raise RuntimeError('lookup exploded')
            return self.lookup(target.value, 15169, 'GOOGLE')(target, ctx, modules)
        with mock.patch.object(server, 'inv_investigate', fake):
            d = self.c.post('/api/attacker-profile/networks', json={}).get_json()
        self.assertEqual((d['looked_up'], d['attackers'], d['resolved'], d['unresolved']), (3, 3, 2, 1))
        g = d['groups'][0]
        self.assertEqual((g['asn'], sorted(i['ip'] for i in g['ips']), g['shared']), (15169, ['8.8.4.4', '8.8.8.8'], True))
        self.assertEqual(d['remaining'], 0)
        prof = self.c.get('/api/attacker-profile?ip=8.8.8.8').get_json()
        self.assertEqual(len(prof['shared_network']['ips']), 2)
        groups = self.c.get('/api/attacker-profile/groups').get_json()
        self.assertEqual(groups['resolved'], 2)

    def test_queue_and_cases_unaffected_by_bulk_lookups(self):
        with mock.patch.object(server, 'inv_investigate', self.lookup('8.8.8.8', 15169, 'GOOGLE')):
            self.c.post('/api/attacker-profile/networks', json={})
        self.assertEqual(inv_store.list_cases(server.HISTORY_DB), [])                  # bulk results never touch saved cases


if __name__ == '__main__':
    unittest.main()
