# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Investigation findings as Incident Queue items, and the re-check used by Verify fix (read-only, standard library).

Stored investigation cases are immutable, so the queue is computed from them without touching the case store:
for every investigated *domain* and every module, the newest clean ("ok") result is authoritative. A newer partial
result (some lookups failed) never erases a finding that an earlier clean result had, because a failed lookup is
not evidence that a problem was fixed. IP targets (attacker lookups) are not queue items. The 'threat' module is
skipped because attack-log and threat-feed items already exist in the queue; 'geo' only produces info notes.
Info-level findings are not queued. Everything here is a lead from public data, not a verdict.
"""
SEVERITY_BASE = {'critical': 90, 'high': 70, 'medium': 45, 'low': 20}
SKIP_MODULES = {'threat', 'geo', 'reports'}
MAX_CASES_PER_TARGET = 12


def _label(score):
    return 'High' if score >= 70 else 'Medium' if score >= 40 else 'Low'


def items_from_cases(cases):
    """cases: full case dicts, newest first. Returns queue items (see incident_queue.build_queue for the shape)."""
    by_target = {}
    for case in cases or []:
        target = (case.get('target') or {})
        if target.get('kind') != 'domain' or not target.get('value'):
            continue
        by_target.setdefault(target['value'].lower(), []).append(case)
    items = []
    for site, tcases in by_target.items():
        tcases = tcases[:MAX_CASES_PER_TARGET]
        modules = {r['module'] for c in tcases for r in c.get('results', []) if r.get('status') in ('ok', 'partial')} - SKIP_MODULES
        for mod in sorted(modules):
            history = [(c, r) for c in tcases for r in c.get('results', []) if r.get('module') == mod and r.get('status') in ('ok', 'partial')]
            pick = next((i for i, h in enumerate(history) if h[1]['status'] == 'ok'), 0)
            case, result = history[pick]
            seen = set()
            for f in result.get('findings', []):
                base = SEVERITY_BASE.get(f.get('severity'))
                if base is None or f['title'] in seen:
                    continue
                seen.add(f['title'])
                since = case.get('created_utc')
                for older_case, older in history[pick + 1:]:
                    if any(g['title'] == f['title'] for g in older.get('findings', [])):
                        since = older_case.get('created_utc')
                    elif older['status'] == 'ok':
                        break                       # a clean result without it ends the streak
                detail = f"{f.get('detail', '')[:300]} From investigation case {case.get('case_id')} ({case.get('created_utc')})."
                items.append({'key': f"investigation|{site}|{f['title']}", 'source': 'investigation', 'site': site, 'title': f['title'],
                              'detail': detail, 'score': base, 'severity': _label(base), 'since': since, 'count': 1,
                              'reasons': [f"Investigation module '{mod}' finding, severity {f['severity']} (base {base})",
                                          'A lead from public data, not a verdict; confirm before acting'],
                              'ref': {'case_id': case.get('case_id'), 'module': mod, 'target': site, 'finding_title': f['title'],
                                      'authorized': bool(case.get('authorized'))}})
    return items


def evaluate_rerun(case, module_id, finding_title):
    """Judge a single-module re-run of an investigation. Returns (result, detail) for the verification record."""
    res = next((r for r in (case or {}).get('results', []) if r.get('module') == module_id), None)
    if not res or res.get('status') in ('skipped', 'error'):
        why = '; '.join((res or {}).get('errors') or []) or (res or {}).get('summary') or 'the module did not run'
        return 'inconclusive', f'The module could not be re-run: {why[:200]}'
    present = any(f.get('title') == finding_title for f in res.get('findings', []))
    if present:
        return 'still_detected', 'The re-run still reports this finding.'
    if res.get('status') == 'partial' or res.get('errors'):
        return 'inconclusive', 'The finding is absent, but some lookups failed, so that is not proof it was fixed.'
    return 'verified_fixed', 'The re-run no longer reports this finding.'
