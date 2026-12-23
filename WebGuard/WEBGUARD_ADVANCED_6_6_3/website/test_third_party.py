# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import unittest
from third_party import extract_references, build_inventory, diff_inventories, same_site

HTML = '''<html><head>
<script src="https://cdn.jsdelivr.net/npm/lib@1/x.js" integrity="sha384-abc" crossorigin="anonymous"></script>
<script src="https://stats.tracker.example/t.js"></script>
<script src="/static/app.js"></script><script src="//cdn.jsdelivr.net/npm/other.js"></script>
<script>inline()</script><script src="data:text/javascript,1"></script>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=X">
<link rel="icon" href="https://img.other.example/i.png">
<script src="https://www.shop.example.org/own.js"></script>
</head></html>'''


class ThirdPartyTests(unittest.TestCase):
    def test_same_site(self):
        self.assertTrue(same_site('shop.example.org', 'shop.example.org'))
        self.assertTrue(same_site('www.shop.example.org', 'shop.example.org'))
        self.assertTrue(same_site('example.org', 'shop.example.org'))
        self.assertFalse(same_site('example.com', 'shop.example.org'))

    def test_extraction(self):
        refs = extract_references(HTML, 'https://shop.example.org/', 'shop.example.org')
        hosts = sorted((r['host'], r['kind'], r['sri']) for r in refs)
        self.assertIn(('cdn.jsdelivr.net', 'script', True), hosts)
        self.assertIn(('cdn.jsdelivr.net', 'script', False), hosts)        # protocol-relative one has no SRI
        self.assertIn(('stats.tracker.example', 'script', False), hosts)
        self.assertIn(('fonts.googleapis.com', 'stylesheet', False), hosts)
        self.assertEqual(len(refs), 4)                                      # own, relative, inline, data:, icon excluded

    def test_inventory_sri_states(self):
        pages = [{'url': '/a', 'external_refs': extract_references(HTML, 'https://shop.example.org/', 'shop.example.org')},
                 {'url': '/b', 'external_refs': [{'host': 'stats.tracker.example', 'kind': 'script', 'sri': False}]}]
        inv = build_inventory('shop.example.org', pages)
        by = {d['domain']: d for d in inv['domains']}
        self.assertEqual(by['stats.tracker.example']['pages'], 2)
        self.assertEqual(by['stats.tracker.example']['sri'], 'none')
        self.assertEqual(by['cdn.jsdelivr.net']['sri'], 'partial')
        self.assertEqual(by['fonts.googleapis.com']['sri'], 'n/a')
        self.assertEqual(inv['pages_scanned'], 2)

    def test_diff(self):
        old = {'domains': [{'domain': 'a.example', 'sri': 'all'}, {'domain': 'gone.example', 'sri': 'none'}]}
        new = {'domains': [{'domain': 'a.example', 'sri': 'none'}, {'domain': 'new.example', 'sri': 'none'}]}
        d = diff_inventories(old, new)
        self.assertEqual((d['new_domains'], d['removed_domains'], d['sri_regressions']), (['new.example'], ['gone.example'], ['a.example']))
        self.assertFalse(diff_inventories(None, new)['available'])

    def test_bad_input(self):
        self.assertEqual(extract_references('', 'https://x.example/', 'x.example'), [])
        self.assertEqual(extract_references('<script src=', 'https://x.example/', 'x.example'), [])


if __name__ == '__main__':
    unittest.main()
