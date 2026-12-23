# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Passive inventory of external scripts and stylesheets (standard library only).

Reads the rendered HTML the crawler already fetched; it makes no extra requests. An external host is any
hostname other than the scanned site's own host (its parent domain and subdomains are treated as the site
itself). Sibling subdomains can therefore appear in the list. A new or unprotected external resource is an
observation to review, not proof of compromise.
"""
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.refs = []

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or '') for k, v in attrs}
        if tag == 'script' and a.get('src'):
            self.refs.append(('script', a['src'], bool(a.get('integrity', '').strip())))
        elif tag == 'link' and 'stylesheet' in a.get('rel', '').lower().split() and a.get('href'):
            self.refs.append(('stylesheet', a['href'], bool(a.get('integrity', '').strip())))


def same_site(host, site_host):
    return bool(host) and (host == site_host or host.endswith('.' + site_host) or site_host.endswith('.' + host))


def extract_references(html, page_url, site_host):
    """Return unique external references on one page as dicts: host, kind, sri."""
    parser = _Collector()
    try:
        parser.feed(html or '')
    except Exception:
        pass
    out, seen = [], set()
    for kind, raw, sri in parser.refs:
        try:
            url = urljoin(page_url, raw.strip())
            parts = urlsplit(url)
        except ValueError:
            continue
        if parts.scheme not in ('http', 'https') or not parts.hostname:
            continue
        host = parts.hostname.lower()
        if same_site(host, (site_host or '').lower()):
            continue
        key = (host, kind, url, sri)
        if key not in seen:
            seen.add(key)
            out.append({'host': host, 'kind': kind, 'url': url, 'sri': sri})
    return out


def build_inventory(site_host, pages):
    """pages: iterable of page dicts that carry 'external_refs'. Returns the per-domain inventory."""
    domains, scanned = {}, 0
    for page in pages:
        scanned += 1
        for ref in page.get('external_refs') or []:
            d = domains.setdefault(ref['host'], {'domain': ref['host'], 'pages': set(), 'scripts': 0, 'stylesheets': 0,
                                                 'scripts_with_sri': 0})
            d['pages'].add(page.get('url'))
            if ref['kind'] == 'script':
                d['scripts'] += 1
                d['scripts_with_sri'] += 1 if ref['sri'] else 0
            else:
                d['stylesheets'] += 1
    rows = []
    for d in domains.values():
        if d['scripts'] == 0:
            sri = 'n/a'                     # stylesheets only: integrity is rarely practical for dynamic CSS
        elif d['scripts_with_sri'] == d['scripts']:
            sri = 'all'
        elif d['scripts_with_sri'] == 0:
            sri = 'none'
        else:
            sri = 'partial'
        rows.append({'domain': d['domain'], 'pages': len(d['pages']), 'scripts': d['scripts'],
                     'stylesheets': d['stylesheets'], 'sri': sri})
    rows.sort(key=lambda r: (-r['pages'], r['domain']))
    return {'site_host': site_host, 'pages_scanned': scanned, 'domains': rows,
            'note': 'Subresource Integrity (SRI) is checked on scripts only. External hosts are observations to review, not proof of compromise.'}


def diff_inventories(old, new):
    """Compare two inventories; either may be None for scans made before this feature existed."""
    if not old or not new:
        return {'available': False, 'new_domains': [], 'removed_domains': [], 'sri_regressions': []}
    o = {d['domain']: d for d in old.get('domains', [])}
    n = {d['domain']: d for d in new.get('domains', [])}
    regress = sorted(dom for dom in set(o) & set(n) if o[dom]['sri'] == 'all' and n[dom]['sri'] in ('none', 'partial'))
    return {'available': True, 'new_domains': sorted(set(n) - set(o)), 'removed_domains': sorted(set(o) - set(n)),
            'sri_regressions': regress}
