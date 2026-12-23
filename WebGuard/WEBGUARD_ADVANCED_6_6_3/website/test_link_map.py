# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Link map graph builder tests (pure functions, no network)."""
import unittest

from investigation.graph import MAX_HOSTS, authoritative, build_graph

ROOT = 'shop.example.org'


def res(module, data=None, status='ok', sources=None, errors=(), findings=()):
    return {'module': module, 'title': module, 'status': status, 'data': data or {}, 'sources': sources or [f'{module}-source'], 'errors': list(errors), 'findings': list(findings), 'summary': ''}


def case(cid, results, created='2026-12-02T10:00:00Z', target=ROOT, kind='domain'):
    return {'case_id': cid, 'created_utc': created, 'finished_utc': created, 'target': {'kind': kind, 'value': target}, 'results': results}


def full_case():
    return case('c1', [
        res('dns', {'records': {'A': ['198.51.100.10'], 'AAAA': [], 'NS': ['ns1.host.example.'], 'MX': ['10 mail.shop.example.org.']}, 'cname': []}),
        res('subdomains', {'names': ['www.shop.example.org', 'old-shop.shop.example.org', 'mail.shop.example.org'], 'resolved': [
            {'name': 'www.shop.example.org', 'state': 'resolves', 'ips': ['198.51.100.10'], 'cname': None},
            {'name': 'old-shop.shop.example.org', 'state': 'nxdomain', 'ips': [], 'cname': 'abandoned.herokuapp.com', 'takeover_candidate': True},
            {'name': 'mail.shop.example.org', 'state': 'resolves', 'ips': ['203.0.113.20'], 'cname': None}]}),
        res('whois', {'registrar': 'Example Registrar', 'nameservers': ['ns1.host.example']}),
        res('ip_asn', {'ips': [{'ip': '198.51.100.10', 'asns': [64500], 'as_names': {'64500': 'EXAMPLEHOST'}, 'prefix': '198.51.100.0/24', 'country': 'US', 'shared_infrastructure': None, 'ptr': ['web.example']},
                               {'ip': '203.0.113.20', 'asns': [64500], 'as_names': {'64500': 'EXAMPLEHOST'}, 'prefix': '203.0.113.0/24', 'country': 'US', 'shared_infrastructure': 'ExampleHost'}]}),
        res('geo', {'locations': [{'ip': '198.51.100.10', 'country': 'Germany', 'country_code': 'DE', 'city': 'Frankfurt'}]}),
        res('email', {'dmarc': 'v=DMARC1; p=none', 'spf': None}),
        res('tls', {'sha256_fingerprint': 'ab' * 32, 'issuer': 'Example CA', 'not_after': '2026-12-20T00:00:00+00:00', 'days_remaining': 18}),
    ])


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.g = build_graph([full_case()])
        self.nodes = {n['id']: n for n in self.g['nodes']}
        self.edges = {e['id']: e for e in self.g['edges']}

    def test_nodes_and_types(self):
        self.assertEqual(self.g['target'], ROOT)
        types = {n['id']: n['type'] for n in self.g['nodes']}
        self.assertEqual(types['domain:shop.example.org'], 'domain')
        self.assertEqual(types['host:mail.shop.example.org'], 'mail')                    # MX role outranks subdomain
        self.assertEqual(types['host:www.shop.example.org'], 'subdomain')
        self.assertEqual(types['host:ns1.host.example'], 'nameserver')
        self.assertEqual(types['host:abandoned.herokuapp.com'], 'external')
        self.assertEqual((types['asn:64500'], types['ip:198.51.100.10'], types['registrar:Example Registrar']), ('network', 'ip', 'registrar'))
        self.assertEqual((types['policy:dmarc'], types['policy:spf']), ('policy', 'policy'))
        self.assertTrue(any(t == 'certificate' for t in types.values()))

    def test_edges_have_confidence_and_evidence(self):
        for e in self.g['edges']:
            self.assertIn(e['confidence'], ('confirmed', 'inferred', 'similar'))
            self.assertTrue(e['evidence'])
            for ev in e['evidence']:
                self.assertTrue({'source', 'module', 'case_id', 'observed_utc', 'detail'} <= set(ev))
        e = self.edges['domain:shop.example.org|ip:198.51.100.10|A record']
        self.assertEqual((e['confidence'], e['evidence'][0]['case_id'], e['evidence'][0]['source']), ('confirmed', 'c1', 'dns-source'))
        self.assertEqual(self.edges['ip:198.51.100.10|asn:64500|origin ASN']['confidence'], 'confirmed')

    def test_takeover_candidate_is_flagged_not_asserted(self):
        n = self.nodes['host:old-shop.shop.example.org']
        self.assertEqual((n['risk'], 'takeover_candidate' in n['flags']), ('high', True))
        self.assertIn('not proof', ' '.join(e['detail'] for e in n['evidence']))
        e = self.edges['host:old-shop.shop.example.org|host:abandoned.herokuapp.com|CNAME record']
        self.assertIn('target not resolving', e['label'])

    def test_inferred_same_network_edge(self):
        inferred = [e for e in self.g['edges'] if e['confidence'] == 'inferred']
        pairs = {frozenset((e['source'], e['target'])) for e in inferred}
        mail, www, dom = 'host:mail.shop.example.org', 'host:www.shop.example.org', 'domain:shop.example.org'
        # mail (203.0.113.20) is in the same AS as www and the domain (198.51.100.10) but shares no IP with either.
        self.assertEqual(pairs, {frozenset((mail, www)), frozenset((mail, dom))})
        self.assertNotIn(frozenset((www, dom)), pairs)           # www and the domain share an IP: already linked, no inference needed
        self.assertIn('does not show common ownership', inferred[0]['evidence'][0]['detail'])

    def test_countries_prefer_location_and_report_source(self):
        ip = self.nodes['ip:198.51.100.10']
        self.assertEqual((ip['country_code'], ip['country_source'], ip['country_name']), ('DE', 'approximate location', 'Germany'))
        ip2 = self.nodes['ip:203.0.113.20']
        self.assertEqual((ip2['country_code'], ip2['country_source'], ip2['country_name']), ('US', 'registry', 'United States of America'))
        self.assertEqual({c['code']: c['nodes'] for c in self.g['summary']['countries']}, {'US': 2, 'DE': 1})   # asn + ip2 in US, ip1 in DE

    def test_policy_and_certificate_flags(self):
        self.assertEqual((self.nodes['policy:dmarc']['label'], self.nodes['policy:dmarc']['risk']), ('DMARC: p=none', 'medium'))
        self.assertEqual((self.nodes['policy:spf']['label'], self.nodes['policy:spf']['risk']), ('SPF: missing', 'medium'))
        self.assertEqual(self.edges['domain:shop.example.org|policy:spf|absent']['label'], 'no SPF record found')
        cert = [n for n in self.g['nodes'] if n['type'] == 'certificate'][0]
        self.assertEqual((cert['risk'], 'expiring_cert' in cert['flags']), ('medium', True))

    def test_summary(self):
        s = self.g['summary']
        self.assertEqual(s['nodes'], len(self.g['nodes']))
        self.assertEqual(s['by_confidence'].get('inferred'), 2)
        self.assertEqual((s['ips_without_network'], s['hidden_hosts']), (0, 0))
        self.assertEqual(self.g['cases_used'][0]['case_id'], 'c1')
        self.assertIn('lead, not proof', self.g['note'])


class SelectionTests(unittest.TestCase):
    def test_partial_never_replaces_clean_and_latest_clean_wins(self):
        old = case('old', [res('dns', {'records': {'A': ['198.51.100.10']}})], created='2026-12-01T00:00:00Z')
        newer_partial = case('p', [res('dns', {'records': {'A': []}}, status='partial', errors=['DoH down'])], created='2026-12-02T00:00:00Z')
        used = authoritative([newer_partial, old])
        self.assertEqual(used['dns'][0]['case_id'], 'old')
        newer_clean = case('n', [res('dns', {'records': {'A': ['203.0.113.7']}})], created='2026-12-03T00:00:00Z')
        g = build_graph([newer_clean, newer_partial, old])
        self.assertIn('ip:203.0.113.7', {n['id'] for n in g['nodes']})
        self.assertNotIn('ip:198.51.100.10', {n['id'] for n in g['nodes']})

    def test_skipped_and_error_modules_ignored_and_ip_cases_excluded(self):
        c = case('c', [res('dns', {'records': {'A': ['198.51.100.10']}}), res('tls', {'sha256_fingerprint': 'cd' * 32}, status='skipped')])
        g = build_graph([c, case('ip', [res('ip_asn', {'ips': []})], target='8.8.8.8', kind='ip')])
        self.assertFalse(any(n['type'] == 'certificate' for n in g['nodes']))
        self.assertEqual(g['target'], ROOT)

    def test_empty_inputs(self):
        for empty in (None, [], [case('ip', [], target='8.8.8.8', kind='ip')]):
            g = build_graph(empty)
            self.assertEqual((g['nodes'], g['edges'], g['target']), ([], [], None))


class EnrichmentAndCapTests(unittest.TestCase):
    def test_cached_ip_info_adds_network_and_country(self):
        c = case('c', [res('dns', {'records': {'A': ['198.51.100.10']}})])
        bare = build_graph([c])
        self.assertEqual(bare['summary']['ips_without_network'], 1)
        info = {'198.51.100.10': {'resolved': True, 'asn': 64500, 'as_name': 'EXAMPLEHOST', 'prefix': '198.51.100.0/24', 'country': 'nl', 'looked_up_utc': '2026-12-02T11:00:00Z',
                                   'location': {'country': 'Netherlands', 'city': 'Amsterdam'}}}
        g = build_graph([c], ip_infos=info)
        nodes = {n['id']: n for n in g['nodes']}
        self.assertEqual((g['summary']['ips_without_network'], nodes['ip:198.51.100.10']['country_code']), (0, 'NL'))
        e = [e for e in g['edges'] if e['relation'] == 'origin ASN'][0]
        self.assertEqual((e['confidence'], e['evidence'][0]['observed_utc']), ('confirmed', '2026-12-02T11:00:00Z'))
        unresolved = build_graph([c], ip_infos={'198.51.100.10': {'resolved': False}})
        self.assertEqual(unresolved['summary']['ips_without_network'], 1)

    def test_host_cap_keeps_risky_hosts_first(self):
        names = [f'h{i:03d}.shop.example.org' for i in range(MAX_HOSTS + 15)]
        rows = [{'name': 'zz-old.shop.example.org', 'state': 'nxdomain', 'ips': [], 'cname': 'x.herokuapp.com', 'takeover_candidate': True}]
        c = case('c', [res('subdomains', {'names': names + ['zz-old.shop.example.org'], 'resolved': rows})])
        g = build_graph([c])
        hosts = [n for n in g['nodes'] if n['id'].startswith('host:') and n['type'] == 'subdomain']
        self.assertLessEqual(len(hosts), MAX_HOSTS)
        self.assertEqual(g['summary']['hidden_hosts'], 16)
        self.assertIn('host:zz-old.shop.example.org', {n['id'] for n in g['nodes']})        # risky one survives the cap

    def test_country_codes_are_validated(self):
        c = case('c', [res('dns', {'records': {'A': ['198.51.100.10']}}), res('ip_asn', {'ips': [{'ip': '198.51.100.10', 'asns': [1], 'as_names': {}, 'country': '<script>'}]})])
        n = {x['id']: x for x in build_graph([c])['nodes']}['ip:198.51.100.10']
        self.assertEqual((n['country_code'], n['country_name']), (None, None))


if __name__ == '__main__':
    unittest.main()
