# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Tests for investigation findings in the queue, Verify fix evaluation, the source self-test and attacker profiles."""
import json
import sqlite3
import types
import unittest
from unittest import mock

import requests

import attacker_profile as ap
from investigation.core import DNSLookupFailed
from investigation.queue_bridge import evaluate_rerun, items_from_cases
from investigation.selftest import PROBES, run_selftest


def case(cid, created, results, kind='domain', target='shop.example.org', authorized=False):
    return {'case_id': cid, 'created_utc': created, 'authorized': authorized, 'target': {'kind': kind, 'value': target}, 'results': results}


def res(module, findings=(), status='ok', errors=()):
    return {'module': module, 'status': status, 'findings': [{'severity': s, 'title': t, 'detail': f'{t} detail'} for s, t in findings], 'errors': list(errors), 'summary': ''}


class QueueBridgeTests(unittest.TestCase):
    def test_selection_scores_and_keys(self):
        c = case('c1', '2026-12-02T10:00:00Z', [res('dns', [('low', 'No CAA record'), ('info', 'No NS records at this name')]),
                                                res('subdomains', [('high', 'Possible subdomain takeover candidate(s)')]),
                                                res('threat', [('high', '1.2.3.4 is listed in a threat feed')]), res('geo', [('info', 'Addresses are in several countries')]),
                                                res('email', [('medium', 'No DMARC record')], status='skipped')])
        items = items_from_cases([c, case('ip1', '2026-12-02T11:00:00Z', [res('ip_asn', [('low', 'No announced route found')])], kind='ip', target='8.8.8.8')])
        got = {(i['title'], i['score'], i['severity']) for i in items}
        self.assertEqual(got, {('No CAA record', 20, 'Low'), ('Possible subdomain takeover candidate(s)', 70, 'High')})
        top = [i for i in items if i['score'] == 70][0]
        self.assertEqual((top['key'], top['source'], top['site']), ('investigation|shop.example.org|Possible subdomain takeover candidate(s)', 'investigation', 'shop.example.org'))
        self.assertEqual((top['ref']['module'], top['ref']['case_id']), ('subdomains', 'c1'))
        self.assertIn('not a verdict', ' '.join(top['reasons']))

    def test_since_streak_and_breaks(self):
        f = [('medium', 'No DMARC record')]
        three = [case('n', '2026-12-03T00:00:00Z', [res('email', f)]), case('m', '2026-12-02T00:00:00Z', [res('email', f)]), case('o', '2026-12-01T00:00:00Z', [res('email', f)])]
        self.assertEqual(items_from_cases(three)[0]['since'], '2026-12-01T00:00:00Z')
        broken = [three[0], case('m', '2026-12-02T00:00:00Z', [res('email', [])]), three[2]]
        self.assertEqual(items_from_cases(broken)[0]['since'], '2026-12-03T00:00:00Z')       # a clean result without it ends the streak
        partial_gap = [three[0], case('m', '2026-12-02T00:00:00Z', [res('email', [], status='partial', errors=['x'])]), three[2]]
        self.assertEqual(items_from_cases(partial_gap)[0]['since'], '2026-12-01T00:00:00Z')  # a failed lookup does not

    def test_partial_result_never_erases_a_finding(self):
        newer = case('new', '2026-12-03T00:00:00Z', [res('email', [], status='partial', errors=['DoH down'])])
        older = case('old', '2026-12-01T00:00:00Z', [res('email', [('medium', 'No DMARC record')])])
        items = items_from_cases([newer, older])
        self.assertEqual([(i['title'], i['ref']['case_id']) for i in items], [('No DMARC record', 'old')])
        clean = case('new2', '2026-12-04T00:00:00Z', [res('email', [])])
        self.assertEqual(items_from_cases([clean, older]), [])                                  # a clean re-run clears it

    def test_per_module_latest_after_partial_rerun(self):
        full = case('full', '2026-12-01T00:00:00Z', [res('dns', [('low', 'No CAA record')]), res('email', [('medium', 'No DMARC record')])])
        only_email = case('re', '2026-12-02T00:00:00Z', [res('email', [])])                        # verify re-run of one module
        titles = {i['title'] for i in items_from_cases([only_email, full])}
        self.assertEqual(titles, {'No CAA record'})                                              # dns finding survives, email cleared

    def test_edge_inputs(self):
        self.assertEqual(items_from_cases(None), [])
        self.assertEqual(items_from_cases([{'target': {}, 'results': []}]), [])
        dup = case('d', 'x', [res('dns', [('low', 'No CAA record'), ('low', 'No CAA record')])])
        self.assertEqual(len(items_from_cases([dup])), 1)

    def test_evaluate_rerun(self):
        t = 'No DMARC record'
        self.assertEqual(evaluate_rerun(case('a', 'x', [res('email', [('medium', t)])]), 'email', t)[0], 'still_detected')
        self.assertEqual(evaluate_rerun(case('a', 'x', [res('email', [])]), 'email', t)[0], 'verified_fixed')
        self.assertEqual(evaluate_rerun(case('a', 'x', [res('email', [], status='partial', errors=['x'])]), 'email', t)[0], 'inconclusive')
        self.assertEqual(evaluate_rerun(case('a', 'x', [res('email', [], status='error', errors=['boom'])]), 'email', t)[0], 'inconclusive')
        self.assertEqual(evaluate_rerun(case('a', 'x', [res('email', [], status='skipped')]), 'email', t)[0], 'inconclusive')
        self.assertEqual(evaluate_rerun(case('a', 'x', []), 'email', t)[0], 'inconclusive')
        self.assertEqual(evaluate_rerun(case('a', 'x', [res('email', [('medium', t)], status='partial', errors=['x'])]), 'email', t)[0], 'still_detected')


def fake_ctx(**over):
    def http_get(url, **kw):
        if 'rdap.org/domain' in url: return {'status': 200, 'text': json.dumps({'ldhName': 'EXAMPLE.ORG'})}
        if 'rdap.org/ip' in url: return {'status': 200, 'text': json.dumps({'name': 'GOGL', 'startAddress': '8.8.8.0', 'endAddress': '8.8.8.255'})}
        if 'crt.sh' in url: return {'status': 200, 'text': json.dumps([{'name_value': 'example.org'}])}
        if 'archive.org' in url: return {'status': 200, 'text': json.dumps([['timestamp', 'original']])}
        raise AssertionError(url)
    base = dict(dns=lambda n, t, **k: {'status': 0, 'ad': False, 'answers': [{'name': n, 'type': 1, 'ttl': 1, 'data': '93.184.216.34'}]},
                records=lambda n, t: ['"15169 | 8.8.8.0/24 | US | arin | 1992-12-01"'], http_get=http_get,
                geo=lambda ip: {'available': True, 'country': 'United States'}, feodo=lambda: [{'ip': '1.2.3.4'}])
    base.update(over)
    return types.SimpleNamespace(**base)


class SelfTestTests(unittest.TestCase):
    def status(self, ctx):
        out = run_selftest(ctx, workers=2)
        return {r['id']: r['status'] for r in out['results']}, out

    def test_all_working(self):
        st, out = self.status(fake_ctx())
        self.assertEqual(set(st.values()), {'working'})
        self.assertEqual((len(out['results']), out['summary']['working']), (len(PROBES), len(PROBES)))
        self.assertTrue(all(isinstance(r['ms'], int) for r in out['results']))

    def test_classification(self):
        def http_get(url, **kw):
            if 'rdap.org/domain' in url: return {'status': 429, 'text': ''}
            if 'rdap.org/ip' in url: return {'status': 200, 'text': 'not json'}
            if 'crt.sh' in url: raise requests.Timeout('slow')
            if 'archive.org' in url: return {'status': 500, 'text': ''}
            raise AssertionError(url)
        st, out = self.status(fake_ctx(http_get=http_get, records=lambda n, t: ['"garbage"'], geo=lambda ip: None, feodo=lambda: None,
                                       dns=lambda *a, **k: (_ for _ in ()).throw(DNSLookupFailed('resolver down'))))
        self.assertEqual(st, {'doh': 'failed', 'rdap_domain': 'rate_limited', 'rdap_ip': 'unexpected_reply', 'cymru': 'unexpected_reply',
                              'ct': 'failed', 'archive': 'failed', 'geo': 'failed', 'feed': 'failed'})
        self.assertEqual(out['summary'], {'working': 0, 'rate_limited': 1, 'failed': 5, 'unexpected_reply': 2})
        details = {r['id']: r['detail'] for r in out['results']}
        self.assertEqual(details['ct'], 'timed out')
        self.assertIn('HTTP 429', details['rdap_domain'])

    def test_missing_geo_provider_and_surprise_exception(self):
        st, _ = self.status(fake_ctx(geo=None, feodo=lambda: (_ for _ in ()).throw(KeyError('boom'))))
        self.assertEqual((st['geo'], st['feed']), ('unexpected_reply', 'failed'))
        self.assertEqual(st['doh'], 'working')                          # other probes unaffected


EV = lambda ip, t=('sql_injection',), status=403, ts=1000, path='/a', site='shop': {'ip': ip, 'ts': ts, 'status': status, 'types': list(t), 'path': path, 'site': site, 'ua': 'curl/8'}


class AttackerProfileTests(unittest.TestCase):
    def test_summary(self):
        s = ap.summarize_ip([EV('8.8.8.8'), EV('8.8.8.8', ('xss',), 200, 2000, '/s'), EV('9.9.9.9')], '8.8.8.8')
        self.assertEqual((s['requests'], s['first_ts'], s['last_ts'], s['payload_got_2xx']), (2, 1000, 2000, True))
        self.assertEqual(s['types'], {'SQL injection': 1, 'Cross-site scripting': 1})
        self.assertIsNone(ap.summarize_ip([], '8.8.8.8'))
        self.assertFalse(ap.summarize_ip([EV('8.8.8.8')], '8.8.8.8')['payload_got_2xx'])

    def test_public_filter_and_ranking(self):
        evs = [EV('8.8.8.8'), EV('8.8.8.8'), EV('9.9.9.9'), EV('192.168.1.5'), EV('not-an-ip'), EV('127.0.0.1')]
        self.assertEqual(ap.attacker_ips(evs), ['8.8.8.8', '9.9.9.9'])
        self.assertEqual(ap.attacker_ips(evs, 1), ['8.8.8.8'])

    def results(self, asn=15169, name='GOOGLE', cdn=None, feed=False):
        return [{'module': 'ip_asn', 'data': {'ips': [{'ip': '8.8.8.8', 'asns': [asn], 'as_names': {asn: name}, 'prefix': '8.8.8.0/24', 'country': 'US', 'shared_infrastructure': cdn, 'ptr': ['dns.google'], 'network': {'name': 'GOGL'}}]}, 'errors': []},
                {'module': 'geo', 'data': {'locations': [{'country': 'United States', 'city': 'Mountain View', 'country_code': 'US'}]}},
                {'module': 'threat', 'findings': [{'title': '8.8.8.8 is listed in a threat feed'}] if feed else []}]

    def test_info_extraction(self):
        i = ap.info_from_results(self.results(feed=True), '8.8.8.8')
        self.assertEqual((i['resolved'], i['asn'], i['as_name'], i['prefix'], i['network_name'], i['feed_match']), (True, 15169, 'GOOGLE', '8.8.8.0/24', 'GOGL', True))
        self.assertEqual(i['location'], {'country': 'United States', 'city': 'Mountain View', 'country_code': 'US'})
        bad = ap.info_from_results([{'module': 'ip_asn', 'data': {'ips': [{'ip': '8.8.8.8'}]}, 'errors': ['ASN lookup failed']}], '8.8.8.8')
        self.assertEqual((bad['resolved'], bad['asn'], bad['errors']), (False, None, ['ASN lookup failed']))
        self.assertFalse(ap.info_from_results([], '8.8.8.8')['resolved'])

    def test_groups_by_network(self):
        evs = [EV('8.8.8.8'), EV('8.8.8.8'), EV('8.8.4.4', ('xss',)), EV('1.1.1.1'), EV('9.9.9.9')]
        mk = lambda ip, asn, name, cdn=None: {'ip': ip, 'resolved': True, 'asn': asn, 'as_name': name, 'prefix': f'{ip}/24', 'country': 'US', 'shared_infrastructure': cdn}
        infos = {'8.8.8.8': mk('8.8.8.8', 15169, 'GOOGLE', 'Google'), '8.8.4.4': mk('8.8.4.4', 15169, 'GOOGLE', 'Google'), '1.1.1.1': mk('1.1.1.1', 13335, 'CLOUDFLARE'),
                 '9.9.9.9': {'ip': '9.9.9.9', 'resolved': False, 'asn': None}}
        out = ap.network_groups(evs, infos)
        self.assertEqual((out['attackers'], out['resolved'], out['unresolved']), (4, 3, 1))
        g = out['groups'][0]
        self.assertEqual((g['asn'], len(g['ips']), g['requests'], g['shared'], g['provider']), (15169, 2, 3, True, 'Google'))
        self.assertEqual(g['types'], ['SQL injection', 'Cross-site scripting'])
        self.assertFalse(out['groups'][1]['shared'])
        self.assertEqual(ap.network_groups([], {})['groups'], [])

    def test_cache_roundtrip_and_prune(self):
        db = sqlite3.connect(':memory:')
        ap.save_info(db, '8.8.8.8', {'ip': '8.8.8.8', 'resolved': True}, '2026-12-02T10:00:00Z')
        self.assertEqual(ap.load_infos(db, {'8.8.8.8'})['8.8.8.8']['looked_up_utc'], '2026-12-02T10:00:00Z')
        ap.save_info(db, '8.8.8.8', {'ip': '8.8.8.8', 'resolved': False}, '2026-12-02T11:00:00Z')
        self.assertEqual(len(ap.load_infos(db)), 1)
        self.assertFalse(ap.load_infos(db)['8.8.8.8']['resolved'])
        with mock.patch.object(ap, 'MAX_ROWS', 3):
            for n in range(6):
                ap.save_info(db, f'1.1.1.{n}', {'ip': f'1.1.1.{n}'}, f'2026-12-03T00:00:0{n}Z')
        self.assertEqual(len(ap.load_infos(db)), 3)

    def test_run_lookup_uses_passive_modules_only(self):
        seen = {}
        def fake_investigate(target, ctx, modules, authorized=False):
            seen.update(modules=modules, authorized=authorized, target=target)
            return {'results': self.results()}
        case_, info = ap.run_lookup('8.8.8.8', None, fake_investigate, lambda ip: types.SimpleNamespace(value=ip, kind='ip'))
        self.assertEqual((seen['modules'], seen['authorized']), ({'ip_asn', 'geo', 'threat'}, False))
        self.assertEqual(info['asn'], 15169)


if __name__ == '__main__':
    unittest.main()
