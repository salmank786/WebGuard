# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Digital Trust Intelligence: evidence-led third-party dependency inventory and drift analysis.

This module only analyses resources already observed in saved WebGuard scans. It does not
fetch third-party code, execute scripts, infer vendor reputation, or label a hash change as compromise.
"""
from collections import defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from urllib.parse import urlsplit

MAX_EXTRA_PAGES = 60        # pages with no outside services that are still added to the graph, per site
MAX_INTERNAL_EDGES = 400    # internal links kept per site


def _resource_fingerprint(ref):
    # This is a fingerprint of observed reference metadata, NOT a hash of remote JS/CSS bytes.
    value = '|'.join(str(ref.get(k, '')) for k in ('kind', 'url', 'host', 'sri'))
    return sha256(value.encode('utf-8', 'replace')).hexdigest()


def _host(url):
    try:
        return (urlsplit(url).hostname or '').lower()
    except Exception:
        return ''


def _resources(scan):
    rows = []
    for page in scan.get('pages') or []:
        page_url = page.get('url') or ''
        headers = {str(k).lower(): str(v) for k, v in (page.get('headers') or {}).items()}
        csp = headers.get('content-security-policy', '')
        for ref in page.get('external_refs') or []:
            host = (ref.get('host') or _host(ref.get('url', ''))).lower()
            if not host:
                continue
            kind = ref.get('kind') or 'resource'
            # Existing 3.28 scans retain host/kind/SRI but not the original URL. Preserve that limitation.
            url = ref.get('url') or ''
            item = {'host': host, 'kind': kind, 'url': url, 'page': page_url,
                    'sri': bool(ref.get('sri')), 'csp_present': bool(csp)}
            item['reference_fingerprint'] = _resource_fingerprint(item)
            rows.append(item)
    return rows


def _scan_summary(scan):
    resources = _resources(scan)
    domains = sorted({r['host'] for r in resources})
    scripts = [r for r in resources if r['kind'] == 'script']
    no_sri = sorted({r['host'] for r in scripts if not r['sri']})
    no_csp = sorted({r['host'] for r in resources if not r['csp_present']})
    return {'site': scan.get('base_url', 'Unknown site'), 'started_utc': scan.get('started_utc'),
            'pages_scanned': len(scan.get('pages') or []), 'resources': resources, 'domains': domains,
            'script_count': len(scripts), 'stylesheet_count': sum(r['kind'] == 'stylesheet' for r in resources),
            'scripts_without_sri': no_sri, 'resources_on_pages_without_csp': no_csp}


def _add_internal_graph(scan, site, graph_nodes, internal_edges):
    """4.3.0: add scanned pages that load no outside service (so the graph can show the whole site) and the internal links between pages
    that are in the graph. Observed links only; capped so a large site cannot make the response huge."""
    pages = [p for p in (scan.get('pages') or []) if p.get('url')]
    csp = lambda p: bool({str(k).lower(): v for k, v in (p.get('headers') or {}).items()}.get('content-security-policy'))
    extra = [p for p in pages if 'page:' + p['url'] not in graph_nodes]
    extra.sort(key=lambda p: (-len(p.get('links') or []), p['url']))
    for p in extra[:MAX_EXTRA_PAGES]:
        graph_nodes['page:' + p['url']] = {'id': 'page:' + p['url'], 'kind': 'site-page', 'label': p['url'], 'site': site, 'csp_present': csp(p)}
    kept = 0
    for p in pages:
        src = 'page:' + p['url']
        if src not in graph_nodes:
            continue
        for target in sorted(set(p.get('links') or [])):
            tk = 'page:' + target
            if tk in graph_nodes and tk != src and kept < MAX_INTERNAL_EDGES:
                internal_edges.add((src, tk))
                kept += 1


def build(site_scans):
    """site_scans: iterable of {latest: scan, previous: scan|None}."""
    sites, domain_pages, graph_nodes, graph_edges, internal_edges = [], defaultdict(set), {}, set(), set()
    all_changes, all_resources = [], []
    for pair in site_scans:
        latest = pair.get('latest') or {}
        previous = pair.get('previous')
        cur = _scan_summary(latest)
        old = _scan_summary(previous) if previous else None
        cur_keys = {(r['host'], r['kind'], r['page'], r['reference_fingerprint']) for r in cur['resources']}
        old_keys = {(r['host'], r['kind'], r['page'], r['reference_fingerprint']) for r in old['resources']} if old else set()
        new_rows = sorted(cur_keys - old_keys)
        removed_rows = sorted(old_keys - cur_keys)
        changed_domains = sorted({r[0] for r in new_rows})
        drift = {'available': bool(old), 'new_references': len(new_rows), 'removed_references': len(removed_rows),
                 'new_domains': sorted(set(cur['domains']) - set(old['domains'])) if old else [],
                 'removed_domains': sorted(set(old['domains']) - set(cur['domains'])) if old else [],
                 'changed_domains': changed_domains,
                 'note': 'A changed reference is a review trigger, not evidence of malicious code.' if old else 'No previous scan is available for comparison.'}
        cur['drift'] = drift
        sites.append({k: v for k, v in cur.items() if k != 'resources'})
        for r in cur['resources']:
            all_resources.append({**r, 'site': cur['site']})
            domain_pages[r['host']].add((cur['site'], r['page']))
            dk, pk = 'domain:' + r['host'], 'page:' + r['page']
            graph_nodes[dk] = {'id': dk, 'kind': 'third-party-domain', 'label': r['host']}
            graph_nodes[pk] = {'id': pk, 'kind': 'site-page', 'label': r['page'], 'site': cur['site'], 'csp_present': r['csp_present']}
            graph_edges.add((pk, dk, r['kind']))
        _add_internal_graph(latest, cur['site'], graph_nodes, internal_edges)
        if old:
            for row in new_rows:
                all_changes.append({'site': cur['site'], 'type': 'new_reference', 'domain': row[0], 'kind': row[1], 'page': row[2]})
            for row in removed_rows:
                all_changes.append({'site': cur['site'], 'type': 'removed_reference', 'domain': row[0], 'kind': row[1], 'page': row[2]})
    domain_rows = []
    for host, pairs in sorted(domain_pages.items()):
        refs = [r for r in all_resources if r['host'] == host]
        scripts = [r for r in refs if r['kind'] == 'script']
        pages = sorted({p for _, p in pairs})
        no_sri = sum(not r['sri'] for r in scripts)
        no_csp = sum(not r['csp_present'] for r in refs)
        domain_rows.append({'domain': host, 'sites': sorted({s for s, _ in pairs}), 'pages': pages,
                            'page_count': len(pages), 'references': len(refs), 'scripts': len(scripts),
                            'stylesheets': sum(r['kind'] == 'stylesheet' for r in refs),
                            'scripts_without_sri': no_sri, 'references_without_csp': no_csp,
                            'status': 'Needs review' if no_sri or no_csp else 'Observed'})
    # Blast radius: affected pages for each dependency, based only on observed references.
    blast_radius = [{'domain': d['domain'], 'affected_pages': d['pages'], 'page_count': d['page_count'],
                     'controls_to_review': (['SRI on external scripts'] if d['scripts_without_sri'] else []) +
                                           (['CSP on pages loading this dependency'] if d['references_without_csp'] else [])}
                    for d in domain_rows]
    return {'available': bool(sites), 'source': 'saved WebGuard website scans', 'sites': sites,
            'domains': domain_rows, 'changes': all_changes,
            'graph': {'nodes': list(graph_nodes.values()),
                      'edges': [{'source': a, 'target': b, 'relation': rel} for a, b, rel in sorted(graph_edges)],
                      'internal_edges': [{'source': a, 'target': b} for a, b in sorted(internal_edges)]},
            'blast_radius': blast_radius,
            'metrics': {'sites_assessed': len(sites), 'third_party_domains': len(domain_rows),
                        'resource_references': len(all_resources),
                        'scripts_without_sri': sum(d['scripts_without_sri'] for d in domain_rows),
                        'new_references': sum(s['drift']['new_references'] for s in sites),
                        'sites_with_comparison': sum(bool(s['drift']['available']) for s in sites)},
            'limitations': ['Inventory includes only external scripts and stylesheets captured in saved scans.',
                            'The graph shows scanned pages and the internal links seen in the scan; very large sites are capped (extra pages 60 and internal links 400 per site).',
                            'Dynamically injected resources, iframe contents, API calls and browser-only imports may be missed.',
                            'Existing scans retain host/kind/SRI metadata, not third-party response bodies or original resource URLs.',
                            'Reference fingerprints are SHA-256 hashes of observed metadata, not hashes of JavaScript or CSS content.',
                            'CSP presence is not a policy-quality assessment; vendor status is not independently verified.',
                            'A new, removed or changed dependency is an investigation lead, not proof of compromise.'],
            'generated_utc': datetime.now(timezone.utc).isoformat()}
