# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""WebGuard 4.3.0: the clickable Dependency Trust Graph. Data (internal links, page details, caps) and static wiring checks."""
import re
import unittest
from pathlib import Path

import digital_trust

ROOT = Path(__file__).parent
B = 'https://example.test'
CSP = {'content-security-policy': "default-src 'self'"}


def page(path, links=(), refs=(), headers=CSP):
    return {'url': B + path, 'headers': headers, 'links': [B + l for l in links], 'external_refs': list(refs)}


def scan(pages):
    return {'base_url': B, 'started_utc': 'now', 'pages': pages}


def build(pages):
    return digital_trust.build([{'latest': scan(pages), 'previous': None}])


class GraphDataTests(unittest.TestCase):
    def test_page_nodes_carry_site_and_csp_flag(self):
        g = build([page('/', refs=[{'host': 'cdn.test', 'kind': 'script', 'sri': False}], headers={}),
                   page('/a', refs=[{'host': 'cdn.test', 'kind': 'script', 'sri': True}])])['graph']
        pages = {n['label']: n for n in g['nodes'] if n['kind'] == 'site-page'}
        self.assertEqual(pages[B + '/']['site'], B)
        self.assertFalse(pages[B + '/']['csp_present'])
        self.assertTrue(pages[B + '/a']['csp_present'])

    def test_pages_without_outside_services_and_internal_links_are_included(self):
        g = build([page('/', links=['/about', '/shop'], refs=[{'host': 'cdn.test', 'kind': 'script', 'sri': True}]),
                   page('/about', links=['/']), page('/shop')])['graph']
        labels = {n['label'] for n in g['nodes'] if n['kind'] == 'site-page'}
        self.assertEqual(labels, {B + '/', B + '/about', B + '/shop'})
        pairs = {(e['source'], e['target']) for e in g['internal_edges']}
        self.assertIn(('page:' + B + '/', 'page:' + B + '/about'), pairs)
        self.assertIn(('page:' + B + '/about', 'page:' + B + '/'), pairs)

    def test_links_to_unscanned_pages_and_self_links_are_ignored(self):
        g = build([page('/', links=['/', '/never-scanned'])])['graph']
        self.assertEqual(g['internal_edges'], [])

    def test_extra_pages_and_internal_links_are_capped(self):
        many = [page(f'/p{i}', links=[f'/p{(i + 1) % 200}']) for i in range(200)]
        g = build(many)['graph']
        self.assertLessEqual(len([n for n in g['nodes'] if n['kind'] == 'site-page']), digital_trust.MAX_EXTRA_PAGES)
        self.assertLessEqual(len(g['internal_edges']), digital_trust.MAX_INTERNAL_EDGES)

    def test_existing_fields_are_unchanged(self):
        r = build([page('/', refs=[{'host': 'cdn.test', 'kind': 'script', 'sri': False}])])
        self.assertEqual(r['metrics']['third_party_domains'], 1)
        self.assertEqual(r['graph']['edges'], [{'source': 'page:' + B + '/', 'target': 'domain:cdn.test', 'relation': 'script'}])

    def test_no_data_has_empty_graph(self):
        r = digital_trust.build([])
        self.assertFalse(r['available'])
        self.assertEqual((r['graph']['nodes'], r['graph']['internal_edges']), ([], []))


class GraphWiringTests(unittest.TestCase):
    HTML = (ROOT / 'static' / 'index.html').read_text(encoding='utf-8')
    JS = (ROOT / 'static' / 'js' / 'digital_trust_graph.js').read_text(encoding='utf-8')
    DT = (ROOT / 'static' / 'js' / 'digital_trust.js').read_text(encoding='utf-8')

    def test_script_is_loaded_before_the_panel_script(self):
        a, b = '/static/js/digital_trust_graph.js', '/static/js/digital_trust.js'
        self.assertIn(a, self.HTML)
        self.assertLess(self.HTML.index(a), self.HTML.index(b))

    def test_panel_hands_its_data_to_the_graph(self):
        self.assertIn('WGTrustGraph.render', self.DT)

    def test_graph_never_uses_innerhtml_or_eval(self):
        for bad in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'eval(', 'document.write'):
            self.assertNotIn(bad, self.JS, bad)

    def test_open_page_link_is_http_only_and_safe(self):
        self.assertIn("x.protocol === 'http:' || x.protocol === 'https:'", self.JS)
        self.assertIn("a.rel = 'noopener noreferrer'", self.JS)

    def test_nodes_are_keyboard_reachable(self):
        for needle in ("tabindex: 0", "role: 'button'", "ev.key === 'Enter'"):
            self.assertIn(needle, self.JS, needle)

    def test_pages_without_csp_are_marked_even_without_dependencies(self):
        self.assertIn('const missingCsp = !p.csp_present;', self.JS)
        self.assertIn("missingCsp ? '#BA7517' : 'currentColor'", self.JS)

    def test_graph_box_is_full_width_and_text_is_honest(self):
        self.assertIn('class="dt-box dt-wide"', self.HTML)
        self.assertIn('not a verdict on the vendor', self.JS)
        self.assertIn('never fetches or runs', self.JS)


if __name__ == '__main__':
    unittest.main()
