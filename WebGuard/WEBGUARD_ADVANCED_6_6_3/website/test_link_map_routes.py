# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Route tests: link map endpoints, network enrichment and the audit log (temporary database, no network)."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, '.')
import server
import attack_logs
from investigation import store as inv_store


def res(module, data=None, status='ok', findings=()):
    return {'module': module, 'title': module, 'status': status, 'summary': '', 'errors': [], 'sources': [f'{module}-src'], 'data': data or {},
            'findings': [{'severity': s, 'title': t, 'detail': t + ' detail'} for s, t in findings]}


def make_case(results, target='shop.example.org', kind='domain', created='2026-12-02T10:00:00Z'):
    return {'target': {'input': target, 'kind': kind, 'value': target}, 'started_utc': created, 'finished_utc': created, 'authorized': False, 'results': results,
            'summary': {'findings': 0, 'highest_severity': None, 'by_severity': {}, 'modules_run': len(results), 'modules_skipped': 0, 'modules_failed': 0}}


DNS = res('dns', {'records': {'A': ['8.8.8.8', '9.9.9.9'], 'NS': [], 'MX': []}})
ASN_ONE = res('ip_asn', {'ips': [{'ip': '8.8.8.8', 'asns': [64500], 'as_names': {'64500': 'EXAMPLEHOST'}, 'prefix': '8.8.8.0/24', 'country': 'US'}]})


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.monitor = server.monitor_mod.Monitor(d / 'h.sqlite3')
        self.patches = [mock.patch.object(server, 'HISTORY_DB', d / 'h.sqlite3'), mock.patch.object(server, 'BACKUP_DIR', d / 'backups'),
                        mock.patch.object(server, 'MONITOR', self.monitor), mock.patch.object(server, 'ATTACK', attack_logs.AttackMonitor()),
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

    def audit(self):
        return self.c.get('/api/audit').get_json()['entries']


class LinkMapTests(Base):
    def test_targets_and_graph(self):
        self.save(make_case([DNS, ASN_ONE]))
        self.save(make_case([res('ip_asn', {'ips': []})], target='8.8.8.8', kind='ip'))
        t = self.c.get('/api/link-map/targets').get_json()['targets']
        self.assertEqual([(x['target'], x['cases']) for x in t], [('shop.example.org', 1)])
        r = self.c.get('/api/link-map?target=Shop.Example.org')
        self.assertEqual(r.status_code, 200)
        g = r.get_json()
        self.assertEqual((g['target'], g['summary']['ips_without_network_list']), ('shop.example.org', ['9.9.9.9']))
        self.assertTrue(all(e['evidence'] for e in g['edges']))
        self.assertEqual(self.c.get('/api/link-map').status_code, 400)
        self.assertEqual(self.c.get('/api/link-map?target=nothing.example').status_code, 404)

    def test_network_enrichment_is_passive_cached_and_adds_flag(self):
        self.save(make_case([DNS, ASN_ONE]))
        seen = {}
        def fake(target, ctx, modules, authorized=False):
            seen.update(modules=modules, authorized=authorized, ip=target.value)
            return make_case([res('ip_asn', {'ips': [{'ip': target.value, 'asns': [64501], 'as_names': {'64501': 'OTHERNET'}, 'prefix': '9.9.9.0/24', 'country': 'NL'}]})], target=target.value, kind='ip')
        with mock.patch.object(server, 'inv_investigate', fake):
            r = self.c.post('/api/link-map/networks', json={'target': 'shop.example.org'})
        g = r.get_json()
        self.assertEqual((r.status_code, seen['modules'], seen['authorized'], g['looked_up']), (200, {'ip_asn', 'geo'}, False, 1))
        node = {n['id']: n for n in g['nodes']}['ip:9.9.9.9']
        self.assertEqual((node['country_code'], g['summary']['ips_without_network']), ('NL', 0))
        again = self.c.get('/api/link-map?target=shop.example.org').get_json()                    # cached, no new lookup
        self.assertEqual(again['summary']['ips_without_network'], 0)
        self.assertEqual(self.c.post('/api/link-map/networks', data='x').status_code, 415)
        self.assertEqual(self.c.post('/api/link-map/networks', json={'target': 'none.example'}).status_code, 404)
        self.assertIn('link_map_lookup', [e['action'] for e in self.audit()])

    def test_lookup_failure_does_not_lose_the_map(self):
        self.save(make_case([DNS]))
        def boom(target, ctx, modules, authorized=False):
            raise RuntimeError('lookup exploded')
        with mock.patch.object(server, 'inv_investigate', boom):
            r = self.c.post('/api/link-map/networks', json={'target': 'shop.example.org'})
        self.assertEqual((r.status_code, r.get_json()['summary']['ips_without_network']), (200, 2))        # still unresolved, reported honestly


class AuditTests(Base):
    def test_investigation_run_and_delete_are_audited(self):
        case = make_case([DNS])
        with mock.patch('investigation.routes.investigate', lambda target, ctx, wanted, authorized=False: case):
            r = self.c.post('/api/investigation/run', json={'target': 'shop.example.org', 'modules': ['dns'], 'authorized': True})
        self.assertEqual(r.status_code, 200)
        cid = r.get_json()['case_id']
        self.assertEqual(self.c.delete(f'/api/investigation/cases/{cid}').status_code, 200)
        entries = {e['action']: e for e in self.audit()}
        self.assertEqual(entries['investigation_run']['target'], 'shop.example.org')
        self.assertIn('"authorized":true', entries['investigation_run']['detail'])
        self.assertEqual(entries['investigation_deleted']['target'], cid)
        self.assertIn('@', entries['investigation_run']['actor'])

    def test_failed_run_is_not_audited(self):
        self.c.post('/api/investigation/run', json={'target': 'not a target!!'})
        self.assertEqual([e for e in self.audit() if e['action'] == 'investigation_run'], [])

    def test_other_actions_are_audited(self):
        self.save(make_case([res('email', [], findings=[('medium', 'No DMARC record')])]))
        key = [i['key'] for i in self.c.get('/api/incidents/queue').get_json()['items'] if i['source'] == 'investigation'][0]
        self.c.post('/api/incidents/status', json={'key': key, 'status': 'assigned'})
        with mock.patch.object(server, 'inv_run_selftest', lambda ctx: {'summary': {'working': 8}}):
            self.c.post('/api/investigation/selftest')
        with mock.patch.object(server, 'inv_investigate', lambda target, ctx, modules, authorized=False: make_case([res('email', [])])):
            self.c.post('/api/incidents/verify', json={'key': key})
        actions = [e['action'] for e in self.audit()]
        for a in ('queue_status', 'source_selftest', 'verify_fix'):
            self.assertIn(a, actions)

    def test_csv_and_limit(self):
        server._audit('queue_status', '=cmd()', 'x')
        r = self.c.get('/api/audit?format=csv')
        self.assertEqual((r.status_code, r.mimetype), (200, 'text/csv'))
        self.assertIn("'=cmd()", r.get_data(as_text=True))
        self.assertIn('attachment', r.headers['Content-Disposition'])
        self.assertEqual(self.c.get('/api/audit?limit=abc').status_code, 400)
        self.assertEqual(len(self.c.get('/api/audit?limit=1').get_json()['entries']), 1)

    def test_audit_failure_never_breaks_actions(self):
        with mock.patch.object(server.audit_log_mod, 'record', side_effect=RuntimeError('disk full')):
            with mock.patch.object(server, 'inv_run_selftest', lambda ctx: {'summary': {}}):
                self.assertEqual(self.c.post('/api/investigation/selftest').status_code, 200)


if __name__ == '__main__':
    unittest.main()
