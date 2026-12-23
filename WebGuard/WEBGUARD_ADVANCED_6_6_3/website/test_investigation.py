# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Investigation Engine tests: no real network. DNS, HTTP, TLS, geolocation and feeds are all injected fakes."""
import json, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, '.')
import investigation as inv
from investigation import core, store, shared
from investigation.core import Context, DNSLookupFailed, parse_target, TargetError, investigate
from investigation import m01_search, m02_dns, m03_whois, m04_ip_asn, m06_subdomains, m08_email, m09_threat, m10_reports

NOW = 1_800_000_000.0   # fixed clock


class FakeDNS:
    """zone: {(name, type): [data,...]}; opts: {(name,type,dnssec,cd): {'status':..,'ad':..}}"""
    def __init__(self, zone, opts=None, fail=()):
        self.zone, self.opts, self.fail, self.calls = zone, opts or {}, set(fail), []

    def __call__(self, name, rtype, dnssec=False, checking_disabled=False, **kw):
        self.calls.append((name, rtype))
        if (name, rtype) in self.fail:
            raise DNSLookupFailed('boom')
        o = self.opts.get((name, rtype, dnssec, checking_disabled), {})
        data = self.zone.get((name, rtype), [])
        answers = []
        for d in data:
            if isinstance(d, tuple):
                answers.append({'name': name, 'type': d[0], 'ttl': 60, 'data': d[1]})
            else:
                answers.append({'name': name, 'type': core.TYPE_CODES[rtype], 'ttl': 60, 'data': d})
        status = o.get('status', 0 if (data or any(k[0] == name for k in self.zone)) else 3)
        return {'status': status, 'ad': o.get('ad', False), 'answers': answers}


def fake_http(routes):
    def get(url, **kw):
        for prefix, resp in routes.items():
            if url.startswith(prefix):
                if isinstance(resp, Exception):
                    raise resp
                r = {'url': url, 'status': 200, 'headers': {}, 'text': ''}
                r.update(resp)
                return r
        return {'url': url, 'status': 404, 'headers': {}, 'text': ''}
    return get


def ctx_for(zone=None, http=None, **kw):
    return Context(doh=FakeDNS(zone or {}, kw.pop('opts', None), kw.pop('fail', ())), http_get=fake_http(http or {}), now=lambda: NOW, **kw)


class TargetTests(unittest.TestCase):
    def test_accepts_urls_hosts_and_public_ips(self):
        self.assertEqual(parse_target('https://Example.ORG/path?q=1').value, 'example.org')
        self.assertEqual(parse_target('example.org').kind, 'domain')
        self.assertEqual(parse_target('8.8.8.8').kind, 'ip')
        self.assertEqual(parse_target('bücher.de').value, 'xn--bcher-kva.de')

    def test_rejects_unsafe_targets(self):
        for bad in ['', 'localhost', '127.0.0.1', '10.0.0.5', '192.168.1.1', '169.254.169.254', '::1', 'http://user:pw@example.org',
                    'intranet', 'printer.local', 'a..b.com', '-bad-.com', 'x' * 300, 'example.test', '1.2.3.999']:
            with self.assertRaises(TargetError, msg=bad):
                parse_target(bad)


class DNSTests(unittest.TestCase):
    def zone(self):
        return {('example.org', 'A'): ['93.184.216.34'], ('example.org', 'NS'): ['a.ns.example.org.', 'b.ns.example.org.'],
                ('example.org', 'MX'): ['10 mail.example.org.'], ('example.org', 'TXT'): ['"v=spf1 -all"']}

    def test_unsigned_without_caa_is_flagged_low(self):
        r = core.run_module(core.REGISTRY['dns'], parse_target('example.org'), ctx_for(self.zone()), False)
        titles = {f['title'] for f in r['findings']}
        self.assertEqual(r['data']['dnssec']['state'], 'unsigned')
        self.assertIn('No CAA record', titles)
        self.assertIn('Domain is not DNSSEC-signed', titles)
        self.assertEqual(r['data']['records']['A'], ['93.184.216.34'])

    def test_signed_when_resolver_sets_ad(self):
        c = ctx_for(self.zone(), opts={('example.org', 'A', True, False): {'ad': True}})
        r = core.run_module(core.REGISTRY['dns'], parse_target('example.org'), c, False)
        self.assertEqual(r['data']['dnssec']['state'], 'signed')

    def test_bogus_dnssec_is_high(self):
        c = ctx_for(self.zone(), opts={('example.org', 'A', True, False): {'status': 2}})
        r = core.run_module(core.REGISTRY['dns'], parse_target('example.org'), c, False)
        self.assertEqual(r['data']['dnssec']['state'], 'bogus')
        self.assertEqual(r['findings'][0]['severity'], 'high')

    def test_lookup_failure_is_partial_not_empty(self):
        c = ctx_for(self.zone(), fail=[('example.org', 'NS')])
        r = core.run_module(core.REGISTRY['dns'], parse_target('example.org'), c, False)
        self.assertEqual(r['status'], 'partial')
        self.assertIsNone(r['data']['records']['NS'])
        self.assertNotIn('Single nameserver', {f['title'] for f in r['findings']})


RDAP = {'ldhName': 'EXAMPLE.ORG', 'status': ['client delete prohibited'],
        'events': [{'eventAction': 'registration', 'eventDate': '2026-12-10T00:00:00Z'}, {'eventAction': 'expiration', 'eventDate': '2027-01-01T00:00:00Z'}],
        'nameservers': [{'ldhName': 'A.NS.EXAMPLE.ORG'}], 'secureDNS': {'delegationSigned': False},
        'entities': [{'roles': ['registrar'], 'vcardArray': ['vcard', [['fn', {}, 'text', 'Example Registrar']]],
                      'entities': [{'roles': ['abuse'], 'vcardArray': ['vcard', [['email', {}, 'text', 'abuse@reg.example']]]}]},
                     {'roles': ['registrant'], 'vcardArray': ['vcard', [['fn', {}, 'text', 'REDACTED FOR PRIVACY']]]}]}


class WhoisTests(unittest.TestCase):
    def test_parse_and_evaluate(self):
        # NOW is 2027-01-15; set expiry window so the domain has already lapsed
        c = ctx_for(http={'https://rdap.org/domain/example.org': {'text': json.dumps(RDAP)}})
        r = core.run_module(core.REGISTRY['whois'], parse_target('example.org'), c, False)
        d = r['data']
        self.assertEqual(d['registrar'], 'Example Registrar')
        self.assertEqual(d['abuse_contact'], 'abuse@reg.example')
        self.assertIn('redacted', d['privacy'])
        titles = {f['title'] for f in r['findings']}
        self.assertIn('Domain registration has expired', titles)
        self.assertIn('No transfer lock', titles)

    def test_young_domain(self):
        doc = dict(RDAP, events=[{'eventAction': 'registration', 'eventDate': '2027-01-10T00:00:00Z'}, {'eventAction': 'expiration', 'eventDate': '2028-01-01T00:00:00Z'}])
        c = ctx_for(http={'https://rdap.org/domain/example.org': {'text': json.dumps(doc)}})
        r = core.run_module(core.REGISTRY['whois'], parse_target('example.org'), c, False)
        self.assertIn('Recently registered domain', {f['title'] for f in r['findings']})

    def test_walks_to_parent_domain(self):
        c = ctx_for(http={'https://rdap.org/domain/shop.example.org': {'status': 404}, 'https://rdap.org/domain/example.org': {'text': json.dumps(RDAP)}})
        r = core.run_module(core.REGISTRY['whois'], parse_target('shop.example.org'), c, False)
        self.assertEqual(r['data']['queried'], 'example.org')

    def test_network_failure_reports_error(self):
        import requests
        c = ctx_for(http={'https://rdap.org': requests.ConnectionError('down')})
        r = core.run_module(core.REGISTRY['whois'], parse_target('example.org'), c, False)
        self.assertEqual(r['status'], 'partial')
        self.assertEqual(r['findings'], [])


class IPASNTests(unittest.TestCase):
    def test_cymru_names_and_parse(self):
        self.assertEqual(m04_ip_asn.cymru_name('1.2.3.4'), '4.3.2.1.origin.asn.cymru.com')
        self.assertTrue(m04_ip_asn.cymru_name('2001:db8::1').endswith('.origin6.asn.cymru.com'))
        p = m04_ip_asn.parse_cymru('"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"')
        self.assertEqual((p['asns'], p['prefix'], p['country']), ([13335], '1.1.1.0/24', 'AU'))
        self.assertIsNone(m04_ip_asn.parse_cymru('garbage'))

    def test_cdn_is_labelled_shared_infrastructure(self):
        zone = {('example.org', 'A'): ['1.1.1.1'], ('1.1.1.1.origin.asn.cymru.com', 'TXT'): ['"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"'],
                ('as13335.asn.cymru.com', 'TXT'): ['"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"']}
        c = ctx_for(zone, http={'https://rdap.org/ip/1.1.1.1': {'text': json.dumps({'name': 'APNIC-LABS', 'startAddress': '1.1.1.0', 'endAddress': '1.1.1.255', 'country': 'AU'})}})
        r = core.run_module(core.REGISTRY['ip_asn'], parse_target('example.org'), c, False)
        row = r['data']['ips'][0]
        self.assertEqual(row['shared_infrastructure'], 'Cloudflare')
        self.assertEqual(row['as_names'][13335], 'CLOUDFLARENET, US')
        self.assertEqual(row['network']['name'], 'APNIC-LABS')
        self.assertIn('Hosted behind shared infrastructure', {f['title'] for f in r['findings']})

    def test_unresolvable_name_is_partial(self):
        r = core.run_module(core.REGISTRY['ip_asn'], parse_target('example.org'), ctx_for({}), False)
        self.assertEqual(r['status'], 'partial')


class GeoTests(unittest.TestCase):
    def test_uses_injected_shared_geo_and_warns_about_cdn(self):
        zone = {('example.org', 'A'): ['93.184.216.34']}
        calls = []
        def geo(ip):
            calls.append(ip)
            return {'available': True, 'country': 'Germany', 'country_code': 'DE', 'city': 'Berlin', 'latitude': 1, 'longitude': 2}
        c = ctx_for(zone, geo=geo)
        c.results['ip_asn'] = {'data': {'ips': [{'shared_infrastructure': 'Cloudflare'}]}}
        r = core.run_module(core.REGISTRY['geo'], parse_target('example.org'), c, False)
        self.assertEqual(calls, ['93.184.216.34'])
        self.assertIn('Location may be a CDN or cloud edge', {f['title'] for f in r['findings']})

    def test_skipped_without_provider(self):
        self.assertEqual(core.run_module(core.REGISTRY['geo'], parse_target('8.8.8.8'), ctx_for(), False)['status'], 'skipped')

    def test_unavailable_geo_is_an_error_note(self):
        c = ctx_for({}, geo=lambda ip: {'available': False, 'error': 'provider down'})
        r = core.run_module(core.REGISTRY['geo'], parse_target('8.8.8.8'), c, False)
        self.assertEqual(r['status'], 'partial')
        self.assertIn('provider down', r['errors'][0])


class SearchTests(unittest.TestCase):
    ROBOTS = "User-agent: *\nDisallow: /admin/\nDisallow: /backup\nSitemap: https://example.org/sitemap.xml\n"
    SITEMAP = '<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.org/</loc></url><url><loc>https://example.org/staging/x</loc></url></urlset>'

    def test_parsers(self):
        self.assertEqual(m01_search.parse_robots(self.ROBOTS)['disallow'], ['/admin/', '/backup'])
        self.assertEqual(m01_search.parse_sitemap(self.SITEMAP)[0][0], 'https://example.org/')
        self.assertEqual(m01_search.parse_sitemap('<!DOCTYPE x [<!ENTITY a "b">]><urlset/>'), ([], []))

    def test_archive_summary_flags_risky_extensions(self):
        a = m01_search.archive_summary([['timestamp', 'original'], ['20100101000000', 'https://example.org/db.sql'], ['20200101000000', 'https://example.org/']])
        self.assertEqual((a['unique_urls'], a['first_seen'][:4], a['risky_urls']), (2, '2010', ['https://example.org/db.sql']))

    def test_full_run_and_no_search_engine_scraping(self):
        http = {'https://example.org/robots.txt': {'text': self.ROBOTS, 'headers': {'content-type': 'text/plain'}},
                'https://example.org/sitemap.xml': {'text': self.SITEMAP},
                'https://example.org/': {'text': '<meta name="robots" content="noindex">', 'headers': {}},
                'https://web.archive.org/cdx': {'text': json.dumps([['timestamp', 'original'], ['20100101000000', 'https://example.org/old.bak']])}}
        c = ctx_for(http=http)
        r = core.run_module(core.REGISTRY['search'], parse_target('example.org'), c, True)
        titles = {f['title'] for f in r['findings']}
        self.assertTrue({'robots.txt advertises sensitive-looking paths', 'Sitemap lists sensitive-looking URLs', 'Home page is set to noindex',
                         'Archived URLs with sensitive file types'} <= titles)
        self.assertEqual(len(r['data']['exposure_queries']), len(m01_search.EXPOSURE_QUERIES))
        self.assertIsNone(r['data']['provider_results'])
        self.assertTrue(all('google.com/search' in q['links']['Google'] for q in r['data']['exposure_queries']))

    def test_optional_provider_is_used_only_when_configured(self):
        c = ctx_for(search_provider=lambda q: [{'title': 't', 'url': 'u', 'snippet': 's'}])
        r = core.run_module(core.REGISTRY['search'], parse_target('example.org'), c, True)
        self.assertEqual(len(r['data']['provider_results']), 4)


class SubdomainTests(unittest.TestCase):
    def test_extract_names(self):
        rows = [{'name_value': '*.example.org\nwww.example.org\nevil.com\nx.example.org.evil.com'}, {'name_value': 'DEV.example.org'}]
        self.assertEqual(m06_subdomains.extract_names(rows, 'example.org'), ['dev.example.org', 'example.org', 'www.example.org'])

    def test_dangling_cname_and_interesting_names(self):
        crt = json.dumps([{'name_value': 'old.example.org'}, {'name_value': 'dev.example.org'}, {'name_value': 'www.example.org'}])
        zone = {('old.example.org', 'A'): [(5, 'gone-site.github.io.')], ('www.example.org', 'A'): [(1, '1.2.3.4')], ('dev.example.org', 'A'): [(1, '1.2.3.5')]}
        c = ctx_for(zone, http={'https://crt.sh': {'text': crt}})
        r = core.run_module(core.REGISTRY['subdomains'], parse_target('example.org'), c, False)
        by = {f['title']: f for f in r['findings']}
        self.assertEqual(by['Possible subdomain takeover candidate(s)']['severity'], 'high')
        self.assertIn('old.example.org -> gone-site.github.io', by['Possible subdomain takeover candidate(s)']['evidence']['names'][0])
        self.assertIn('Non-production or administrative names are publicly visible', by)
        self.assertEqual(r['data']['count'], 3)

    def test_ct_outage_is_reported(self):
        import requests
        c = ctx_for(http={'https://crt.sh': requests.Timeout('slow')})
        r = core.run_module(core.REGISTRY['subdomains'], parse_target('example.org'), c, False)
        self.assertEqual(r['status'], 'partial')
        self.assertIn('crt.sh unavailable', r['errors'][0])


class TLSTests(unittest.TestCase):
    def test_active_module_needs_authorisation(self):
        c = ctx_for(tls_analyze=lambda *a: {})
        r = core.run_module(core.REGISTRY['tls'], parse_target('example.org'), c, False)
        self.assertEqual(r['status'], 'skipped')

    def test_wraps_cert_report_and_checks_hsts(self):
        rep = {'grade': 'B', 'tls_version': 'TLSv1.3', 'days_remaining': 20, 'findings': [{'severity': 'medium', 'title': 'Certificate expires soon', 'detail': '20 days remaining.'}]}
        c = ctx_for(tls_analyze=lambda h, p, t: rep, http={'https://example.org/': {'headers': {}}})
        r = core.run_module(core.REGISTRY['tls'], parse_target('example.org'), c, True)
        self.assertEqual({f['title'] for f in r['findings']}, {'Certificate expires soon', 'No HSTS header'})

    def test_handshake_failure(self):
        def boom(*a): raise ConnectionRefusedError('refused')
        r = core.run_module(core.REGISTRY['tls'], parse_target('example.org'), ctx_for(tls_analyze=boom), True)
        self.assertEqual(r['status'], 'partial')
        self.assertEqual(r['findings'][0]['severity'], 'medium')


class EmailTests(unittest.TestCase):
    def test_missing_records_and_dkim_probe(self):
        zone = {('example.org', 'MX'): ['10 mail.example.org.'], ('google._domainkey.example.org', 'TXT'): ['"v=DKIM1; k=rsa; p=MIGf"']}
        r = core.run_module(core.REGISTRY['email'], parse_target('example.org'), ctx_for(zone), False)
        titles = {f['title'] for f in r['findings']}
        self.assertEqual(r['data']['verdict'], 'exposed')
        self.assertIn('No DMARC record', titles)
        self.assertEqual(r['data']['dkim'][0]['selector'], 'google')
        self.assertIn('No MTA-STS policy', titles)

    def test_protected_domain(self):
        zone = {('example.org', 'TXT'): ['"v=spf1 include:_spf.example.net -all"'], ('_dmarc.example.org', 'TXT'): ['"v=DMARC1; p=reject; rua=mailto:r@example.org"'],
                ('example.org', 'MX'): ['10 m.example.org.'], ('_mta-sts.example.org', 'TXT'): ['"v=STSv1; id=1"']}
        r = core.run_module(core.REGISTRY['email'], parse_target('example.org'), ctx_for(zone), False)
        self.assertEqual(r['data']['verdict'], 'protected')
        self.assertTrue(r['data']['mta_sts'])

    def test_dns_failure_gives_unknown_verdict(self):
        r = core.run_module(core.REGISTRY['email'], parse_target('example.org'), ctx_for({}, fail=[('example.org', 'TXT')]), False)
        self.assertEqual(r['data']['verdict'], 'unknown')
        self.assertTrue(r['errors'])


class ThreatTests(unittest.TestCase):
    def test_feed_and_live_monitor_sightings(self):
        zone = {('example.org', 'A'): ['8.8.4.4']}
        events = [{'ip': '8.8.4.4', 'ts': NOW - 100, 'site': 'shop', 'types': ['sqli'], 'severity': 'high', 'replay': False},
                  {'ip': '8.8.4.4', 'ts': NOW - 90000, 'site': 'old', 'types': ['xss'], 'severity': 'high', 'replay': False},
                  {'ip': '8.8.4.4', 'ts': NOW - 10, 'site': 'x', 'types': ['xss'], 'severity': 'high', 'replay': True}]
        c = ctx_for(zone, feodo=lambda: [{'ip': '8.8.4.4', 'source': 'Feodo', 'category': 'Emotet'}],
                    attack_sources=lambda: {'enabled': True, 'events': events},
                    monitor_site=lambda h: {'url': 'https://example.org', 'state': 'ok', 'dns': ['1.1.1.1'], 'active_incidents': 0, 'uptime_24h': 100})
        r = core.run_module(core.REGISTRY['threat'], parse_target('example.org'), c, False)
        titles = [f['title'] for f in r['findings']]
        self.assertIn('8.8.4.4 is listed in a threat feed', titles)
        self.assertIn('8.8.4.4 was seen attacking your monitored sites', titles)
        self.assertEqual(r['data']['live_monitor']['sightings']['8.8.4.4']['events'], 1)       # old + replay excluded
        self.assertIn('Live DNS differs from the monitor\'s last observation', titles)

    def test_unavailable_sources_do_not_claim_clean(self):
        r = core.run_module(core.REGISTRY['threat'], parse_target('8.8.8.8'), ctx_for(feodo=lambda: None), False)
        self.assertEqual(r['status'], 'partial')
        self.assertFalse(r['data']['feed']['checked'])
        self.assertEqual(r['findings'], [])


class BridgeTests(unittest.TestCase):
    def test_bridges_are_read_only_and_fail_safe(self):
        class Attack:
            enabled = True
            def __init__(self): self.events = [{'ip': '1.1.1.1'}]
            def recent_events(self): return list(self.events)
        a = Attack()
        b = shared.build_bridges(attack=a)
        view = b['attack_sources']()
        view['events'].append({'ip': 'x'}); view['events'][0]['ip'] = 'mutated-copy-only'
        self.assertEqual(len(a.events), 1)                                   # list copy: monitor list untouched
        class Broken:
            def recent_events(self): raise RuntimeError('x')
        self.assertIsNone(shared.build_bridges(attack=Broken())['attack_sources']())

    def test_feed_cached_and_failures_not_cached(self):
        n = {'c': 0}
        def collect(args):
            n['c'] += 1
            return ([{'ip': '1.1.1.1'}] if n['c'] > 1 else []), []
        b = shared.build_bridges(collect_feed=collect, clock=lambda: 0)
        self.assertIsNone(b['feodo']())
        self.assertEqual(len(b['feodo']()), 1)
        b['feodo']()
        self.assertEqual(n['c'], 2)


class EngineTests(unittest.TestCase):
    def test_one_failing_module_does_not_break_the_case(self):
        spec = core.ModuleSpec('boom', 99, 'Boom', '', False, ('domain',), lambda t, c: 1 / 0)
        res = core.run_module(spec, parse_target('example.org'), ctx_for(), True)
        self.assertEqual(res['status'], 'error')

    def test_investigate_orders_by_priority_and_skips_active_without_consent(self):
        case = investigate(parse_target('example.org'), ctx_for(), authorized=False)
        self.assertEqual([r['module'] for r in case['results']], ['search', 'dns', 'whois', 'ip_asn', 'geo', 'subdomains', 'tls', 'email', 'threat'])
        states = {r['module']: r['status'] for r in case['results']}
        self.assertEqual((states['search'], states['tls']), ('skipped', 'skipped'))
        self.assertEqual(case['summary']['modules_skipped'], 3)       # search, tls, geo (no provider)

    def test_ip_target_skips_domain_only_modules(self):
        case = investigate(parse_target('8.8.8.8'), ctx_for(), authorized=True)
        states = {r['module']: r['status'] for r in case['results']}
        self.assertEqual(states['dns'], 'skipped')
        self.assertIn(states['ip_asn'], ('ok', 'partial'))


class ReportTests(unittest.TestCase):
    def case(self):
        return {'case_id': 'abc', 'target': {'input': 'x', 'kind': 'domain', 'value': 'example.org'}, 'started_utc': 's', 'finished_utc': 'f', 'authorized': True,
                'summary': {'findings': 1, 'by_severity': {'info': 0, 'low': 0, 'medium': 0, 'high': 1, 'critical': 0}, 'highest_severity': 'high', 'modules_run': 1, 'modules_skipped': 0, 'modules_failed': 0},
                'results': [{'module': 'dns', 'title': 'DNS', 'priority': 2, 'status': 'ok', 'summary': 's', 'data': {}, 'sources': ['src'], 'errors': ['note <b>'],
                             'findings': [{'severity': 'high', 'title': '<script>alert(1)</script>', 'detail': 'a & b'}]}]}

    def test_html_is_escaped_and_scriptless(self):
        out = m10_reports.to_html(self.case())
        self.assertNotIn('<script>', out)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', out)
        self.assertIn('Limitations', out)

    def test_markdown_and_json(self):
        md = m10_reports.to_markdown(self.case())
        self.assertIn('# WebGuard investigation: example.org', md)
        self.assertIn('**HIGH**', md)
        self.assertEqual(json.loads(m10_reports.to_json(self.case()))['case_id'], 'abc')


class RouteTests(unittest.TestCase):
    def setUp(self):
        import server
        self.server = server
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / 'h.sqlite3'
        zone = {('example.org', 'A'): ['93.184.216.34'], ('example.org', 'NS'): ['a.', 'b.']}
        self.ctx = ctx_for(zone, http={'https://rdap.org/domain/example.org': {'text': json.dumps(RDAP)}})
        self.p = mock.patch.object(server, 'make_investigation_context', lambda: self.ctx)
        self.p2 = mock.patch.object(server, 'HISTORY_DB', self.db)
        self.p.start(); self.p2.start()
        # routes were registered with the original factory; rebind through a fresh app for isolation
        from flask import Flask
        from investigation.routes import register_routes
        self.app = Flask('t')
        register_routes(self.app, lambda: self.db, lambda: self.ctx)
        self.c = self.app.test_client()

    def tearDown(self):
        self.p.stop(); self.p2.stop(); self.tmp.cleanup()

    def test_modules_listing(self):
        d = self.c.get('/api/investigation/modules').get_json()
        self.assertEqual([m['priority'] for m in d['modules']], list(range(1, 11)))

    def test_bad_input(self):
        self.assertEqual(self.c.post('/api/investigation/run', json={'target': '127.0.0.1'}).status_code, 400)
        self.assertEqual(self.c.post('/api/investigation/run', json={'target': 'example.org', 'modules': ['nope']}).status_code, 400)
        self.assertEqual(self.c.post('/api/investigation/run', json={'target': 'example.org', 'modules': 'dns'}).status_code, 400)
        self.assertEqual(self.c.post('/api/investigation/run', json={'target': 'example.org', 'modules': ['reports']}).status_code, 400)

    def test_authorised_must_be_literal_true(self):
        r = self.c.post('/api/investigation/run', json={'target': 'example.org', 'modules': ['tls'], 'authorized': 'yes'}).get_json()
        self.assertEqual(r['results'][0]['status'], 'skipped')

    def test_run_save_list_report_delete(self):
        r = self.c.post('/api/investigation/run', json={'target': 'https://example.org/x', 'modules': ['dns', 'whois']})
        self.assertEqual(r.status_code, 200)
        case = r.get_json()
        cid = case['case_id']
        self.assertEqual([x['module'] for x in case['results']], ['dns', 'whois'])
        self.assertEqual(self.c.get('/api/investigation/cases').get_json()['cases'][0]['case_id'], cid)
        self.assertEqual(self.c.get(f'/api/investigation/cases/{cid}').get_json()['target']['value'], 'example.org')
        for fmt, needle in (('html', '<h1>'), ('md', '# WebGuard'), ('json', '"case_id"')):
            rep = self.c.get(f'/api/investigation/cases/{cid}/report?format={fmt}')
            self.assertEqual(rep.status_code, 200)
            self.assertIn(needle, rep.get_data(as_text=True))
        self.assertIn("default-src 'none'", self.c.get(f'/api/investigation/cases/{cid}/report').headers['Content-Security-Policy'])
        self.assertEqual(self.c.get(f'/api/investigation/cases/{cid}/report?format=exe').status_code, 400)
        self.assertEqual(self.c.delete(f'/api/investigation/cases/{cid}').status_code, 200)
        self.assertEqual(self.c.get(f'/api/investigation/cases/{cid}').status_code, 404)

    def test_store_only_adds_its_own_table(self):
        import sqlite3
        self.c.post('/api/investigation/run', json={'target': 'example.org', 'modules': ['dns']})
        names = {r[0] for r in sqlite3.connect(self.db).execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertEqual(names, {'investigation_cases'})

    def test_real_server_registers_routes(self):
        rules = {r.rule for r in self.server.app.url_map.iter_rules()}
        self.assertIn('/api/investigation/run', rules)


if __name__ == '__main__':
    unittest.main()
