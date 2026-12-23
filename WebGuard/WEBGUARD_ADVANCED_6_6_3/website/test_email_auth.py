# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest
from unittest import mock
import requests
import email_auth as ea


def fake(zone):
    calls = []
    def fetch(name):
        calls.append(name)
        v = zone.get(name, [])
        if isinstance(v, Exception):
            raise v
        return v
    fetch.calls = calls
    return fetch


class ParseTests(unittest.TestCase):
    def test_join_txt_chunks(self):
        self.assertEqual(ea.join_txt('"v=spf1 include:a.example " "-all"'), 'v=spf1 include:a.example -all')
        self.assertEqual(ea.join_txt('v=spf1 -all'), 'v=spf1 -all')

    def test_candidates(self):
        self.assertEqual(ea.candidate_domains('www.shop.example.com'), ['www.shop.example.com', 'shop.example.com', 'example.com'])
        self.assertEqual(ea.candidate_domains('www.example.co.uk'), ['www.example.co.uk', 'example.co.uk'])
        self.assertEqual(ea.candidate_domains('localhost'), [])
        self.assertEqual(ea.candidate_domains('203.0.113.7'), [])

    def test_spf_verdicts(self):
        good = ea.analyze_spf(['v=spf1 include:_spf.example.net -all'])
        self.assertEqual(good['status'], 'good')
        self.assertEqual(ea.analyze_spf(['v=spf1 include:x ~all'])['status'], 'good')      # soft fail is only a low note
        self.assertEqual(ea.analyze_spf(['v=spf1 +all'])['status'], 'bad')
        self.assertEqual(ea.analyze_spf(['v=spf1 ?all'])['status'], 'weak')
        self.assertEqual(ea.analyze_spf(['v=spf1 mx'])['status'], 'weak')                  # no "all"
        self.assertEqual(ea.analyze_spf(['v=spf1 -all', 'v=spf1 ~all'])['status'], 'bad')  # two records
        self.assertIsNone(ea.analyze_spf(['google-site-verification=abc', 'v=spf10 x']))

    def test_spf_lookup_counting_and_ptr(self):
        many = 'v=spf1 ' + ' '.join(f'include:i{i}.example' for i in range(11)) + ' -all'
        r = ea.analyze_spf([many])
        self.assertEqual((r['lookups'], r['status']), (11, 'bad'))
        r = ea.analyze_spf(['v=spf1 ptr ip4:1.2.3.4 -all'])
        self.assertTrue(any('ptr' in s for _, s in r['findings']))
        self.assertEqual(ea.analyze_spf(['v=spf1 redirect=_spf.example.net'])['status'], 'good')

    def test_dmarc(self):
        self.assertEqual(ea.analyze_dmarc(['v=DMARC1; p=reject; rua=mailto:a@x.example'])['status'], 'good')
        self.assertEqual(ea.analyze_dmarc(['v=DMARC1; p=none; rua=mailto:a@x.example'])['status'], 'weak')
        self.assertEqual(ea.analyze_dmarc(['v=DMARC1; rua=mailto:a@x.example'])['status'], 'bad')
        r = ea.analyze_dmarc(['v=DMARC1; p=reject; sp=none; pct=50'])
        self.assertEqual(r['status'], 'weak')
        self.assertTrue(any('50%' in f[1] for f in r['findings']))
        self.assertIsNone(ea.analyze_dmarc(['v=spf1 -all']))
        self.assertEqual(ea.analyze_dmarc(['v=DMARC1; p=reject', 'v=DMARC1; p=none'])['status'], 'bad')


class CheckTests(unittest.TestCase):
    def test_protected_domain_found_on_parent(self):
        f = fake({'example.com': ['v=spf1 include:_spf.example.net -all'], '_dmarc.example.com': ['v=DMARC1; p=reject; rua=mailto:r@example.com']})
        r = ea.check_domain('www.example.com', f)
        self.assertEqual((r['verdict'], r['spf_at'], r['dmarc_at']), ('protected', 'example.com', 'example.com'))
        self.assertEqual(r['errors'], [])

    def test_exposed_when_neither_exists(self):
        r = ea.check_domain('www.example.com', fake({}))
        self.assertEqual((r['verdict'], r['spf_status'], r['dmarc_status']), ('exposed', 'missing', 'missing'))

    def test_partial(self):
        r = ea.check_domain('example.com', fake({'example.com': ['v=spf1 -all']}))
        self.assertEqual(r['verdict'], 'partial')
        r = ea.check_domain('example.com', fake({'example.com': ['v=spf1 -all'], '_dmarc.example.com': ['v=DMARC1; p=none; rua=mailto:a@b.c']}))
        self.assertEqual(r['verdict'], 'partial')

    def test_failed_lookup_is_unknown_not_missing(self):
        r = ea.check_domain('example.com', fake({'example.com': ea.LookupError_('timeout'), '_dmarc.example.com': ea.LookupError_('timeout')}))
        self.assertEqual(r['verdict'], 'unknown')
        self.assertIsNone(r['spf_status'])
        self.assertTrue(r['errors'])

    def test_ip_or_single_label_host(self):
        r = ea.check_domain('localhost', fake({}))
        self.assertEqual(r['verdict'], 'exposed' if not r['errors'] else 'unknown')
        self.assertTrue(r['errors'])


class DohTests(unittest.TestCase):
    def resp(self, payload, status=200):
        m = mock.Mock(status_code=status)
        m.json.return_value = payload
        m.raise_for_status.side_effect = None if status < 400 else requests.HTTPError('bad')
        return m

    def test_parses_answers(self):
        payload = {'Status': 0, 'Answer': [{'type': 16, 'data': '"v=spf1 " "-all"'}, {'type': 5, 'data': 'cname.'}]}
        with mock.patch('email_auth.requests.get', return_value=self.resp(payload)) as g:
            self.assertEqual(ea.doh_fetch_txt('example.com'), ['v=spf1 -all'])
            self.assertEqual(g.call_args.kwargs['params'], {'name': 'example.com', 'type': 'TXT'})

    def test_nxdomain_is_empty_and_errors_raise(self):
        with mock.patch('email_auth.requests.get', return_value=self.resp({'Status': 3})):
            self.assertEqual(ea.doh_fetch_txt('nope.example'), [])
        with mock.patch('email_auth.requests.get', return_value=self.resp({'Status': 2})):
            with self.assertRaises(ea.LookupError_):
                ea.doh_fetch_txt('x.example')
        with mock.patch('email_auth.requests.get', side_effect=requests.ConnectionError('offline')):
            with self.assertRaises(ea.LookupError_):
                ea.doh_fetch_txt('x.example')


if __name__ == '__main__':
    unittest.main()
