# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Compare two saved WebGuard scan results (read-only, standard library only).

Both inputs are the JSON documents already stored in the scan history. The
output lists what changed between an older and a newer scan so that security
drift is visible. A difference is an observation, not proof of a problem.
"""
from third_party import diff_inventories


def _pages(result):
    return {p['url']: p for p in result.get('pages', []) if p.get('url')}


def _orphans(result):
    return {o['url']: o for o in result.get('orphan_candidates', []) if o.get('url')}


def _findings(result):
    return {(f.get('url'), f.get('type')): f for f in result.get('findings', [])}


def _missing_headers(page):
    return {k for k, v in (page.get('security_headers') or {}).items() if not v}


def diff_scans(old, new):
    """Return the differences from ``old`` to ``new``."""
    op, np_ = _pages(old), _pages(new)
    oo, no = _orphans(old), _orphans(new)
    of, nf = _findings(old), _findings(new)

    header_changes = []
    for url in sorted(set(op) & set(np_)):
        before, after = _missing_headers(op[url]), _missing_headers(np_[url])
        lost, gained = sorted(after - before), sorted(before - after)
        if lost or gained:
            header_changes.append({'url': url, 'now_missing': lost, 'now_present': gained})

    status_changes = [
        {'url': u, 'before': op[u].get('status'), 'after': np_[u].get('status')}
        for u in sorted(set(op) & set(np_)) if op[u].get('status') != np_[u].get('status')
    ]

    def keyed(keys, source):
        return [{'url': k[0], 'type': k[1], 'severity': source[k].get('severity')} for k in sorted(keys, key=str)]

    total_missing_old = sum(len(_missing_headers(p)) for p in op.values())
    total_missing_new = sum(len(_missing_headers(p)) for p in np_.values())
    old_risk = (old.get('risk') or {}).get('overall')
    new_risk = (new.get('risk') or {}).get('overall')

    return {
        'old': {'started_utc': old.get('started_utc'), 'base_url': old.get('base_url')},
        'new': {'started_utc': new.get('started_utc'), 'base_url': new.get('base_url')},
        'same_site': old.get('base_url') == new.get('base_url'),
        'pages_added': sorted(set(np_) - set(op)),
        'pages_removed': sorted(set(op) - set(np_)),
        'orphans_added': sorted(set(no) - set(oo)),
        'orphans_removed': sorted(set(oo) - set(no)),
        'findings_added': keyed(set(nf) - set(of), nf),
        'findings_resolved': keyed(set(of) - set(nf), of),
        'header_changes': header_changes,
        'status_changes': status_changes,
        'missing_headers': {'before': total_missing_old, 'after': total_missing_new,
                            'delta': total_missing_new - total_missing_old},
        'risk': {'before': old_risk, 'after': new_risk, 'changed': old_risk != new_risk},
        'crawl_complete': {'before': old.get('crawl_complete'), 'after': new.get('crawl_complete')},
        'third_party': diff_inventories(old.get('third_party'), new.get('third_party')),
        'note': ('Differences can also come from a different page limit, scan mode or crawl '
                 'completeness, so confirm changes manually before acting on them.'),
    }
