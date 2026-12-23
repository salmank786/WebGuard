# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Evidence-led Sentinel Intelligence views over configured access-log telemetry.

Only real, non-replay, globally routable source-IP events are included. Relationships
are observed attribute matches, never attribution or proof of compromise.
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import ipaddress
import json


def _public_ip(value):
    try:
        return ipaddress.ip_address(str(value)).is_global
    except ValueError:
        return False


def _event_id(e):
    fields = [e.get(k) for k in ('ip', 'ts', 'site', 'path', 'method', 'status', 'types')]
    raw = json.dumps(fields, sort_keys=True, separators=(',', ':'), default=str)
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]


def build(events, scans=None, incidents=None, now=None):
    scans, incidents = scans or [], incidents or []
    ev = [e for e in events if isinstance(e, dict) and not e.get('replay') and _public_ip(e.get('ip'))]
    by_ip, by_site, by_path = defaultdict(list), defaultdict(list), defaultdict(list)
    for e in ev:
        by_ip[str(e['ip'])].append(e)
        by_site[str(e.get('site') or 'Unlabelled site')].append(e)
        by_path[str(e.get('path') or '/')].append(e)

    behaviours = []
    for ip, rows in sorted(by_ip.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        techniques = sorted({str(t) for e in rows for t in (e.get('types') or [])})
        sites = sorted({str(e.get('site') or 'Unlabelled site') for e in rows})
        paths = sorted({str(e.get('path') or '/') for e in rows})
        severity = max((str(e.get('severity', 'low')).lower() for e in rows),
                       key=lambda x: {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}.get(x, 0))
        behaviours.append({'ip': ip, 'events': len(rows), 'techniques': techniques, 'sites': sites,
                           'paths': paths[:12], 'severity': severity,
                           'first_seen': min(float(e.get('ts') or 0) for e in rows),
                           'last_seen': max(float(e.get('ts') or 0) for e in rows),
                           'confidence': 'repeated observed pattern' if len(rows) > 1 else 'single observed indicator'})

    nodes, edges, edge_index = {}, [], {}
    def add_node(kind, key, label, count=0):
        item = nodes.setdefault(key, {'id': key, 'kind': kind, 'label': str(label)[:180], 'event_count': 0})
        item['event_count'] += count
    def add_edge(a, b, relation):
        key = (a, b, relation)
        if key not in edge_index:
            edge_index[key] = {'source': a, 'target': b, 'relation': relation, 'count': 0}
            edges.append(edge_index[key])
        edge_index[key]['count'] += 1

    timeline, event_evidence = [], []
    story_groups = defaultdict(list)
    for e in ev:
        ip, site, path = str(e['ip']), str(e.get('site') or 'Unlabelled site'), str(e.get('path') or '/')
        ik, sk, pk = 'ip:' + ip, 'site:' + site, 'path:' + path
        add_node('source', ik, ip, 1); add_node('site', sk, site, 1); add_node('path', pk, path, 1)
        add_edge(ik, sk, 'observed-at'); add_edge(ik, pk, 'requested'); add_edge(sk, pk, 'path-observed-on')
        eid = _event_id(e)
        item = {'event_id': eid, 'timestamp': e.get('ts', 0), 'ip': ip, 'site': site, 'path': path,
                'method': e.get('method'), 'status': e.get('status'), 'severity': e.get('severity'),
                'techniques': e.get('types') or [], 'evidence_ref': 'access-log-event:' + eid}
        timeline.append(item); event_evidence.append({'event_id': eid, 'source': 'configured access logs', 'site': site, 'timestamp': e.get('ts', 0)})
        story_groups[(ip, site)].append(item)

    timeline.sort(key=lambda x: float(x.get('timestamp') or 0), reverse=True)
    stories = []
    for (ip, site), rows in sorted(story_groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        ordered = sorted(rows, key=lambda x: float(x.get('timestamp') or 0))
        stories.append({'source_ip': ip, 'site': site, 'event_count': len(ordered),
                        'first_seen': ordered[0]['timestamp'], 'last_seen': ordered[-1]['timestamp'],
                        'events': ordered[-50:],
                        'interpretation': 'Chronological grouping by shared source IP and site; not proof that one actor controlled the requests.'})

    types = Counter(str(t) for e in ev for t in (e.get('types') or []))
    # Keep incident context as supplied; do not imply a log event caused an incident.
    incident_context = []
    for inc in incidents[:100]:
        incident_context.append({'source': inc.get('source'), 'site': inc.get('site'), 'title': inc.get('title'),
                                 'severity': inc.get('severity'), 'status': inc.get('status'),
                                 'since': inc.get('since'), 'ref': inc.get('ref')})
    return {'available': bool(ev), 'source': 'configured access logs', 'events_considered': len(ev),
            'unique_public_sources': len(by_ip), 'sites_observed': len(by_site),
            'related_evidence_links': len(edges), 'behaviour': behaviours[:50],
            'graph': {'nodes': list(nodes.values())[:250], 'edges': edges[:600]},
            'timeline': timeline[:200], 'stories': stories[:100],
            'event_evidence': event_evidence[:200],
            'technique_counts': [{'technique': k, 'count': v} for k, v in types.most_common()],
            'exposure': {'saved_scans': len(scans), 'findings_available': sum(len(s.get('findings', []) or []) for s in scans),
                         'active_incidents': len(incidents)},
            'incident_context': incident_context,
            'generated_utc': datetime.now(timezone.utc).isoformat(),
            'limitations': ['Only configured access-log events classified by WebGuard are included.',
                            'No events means no evidence is currently available; it does not mean the site is safe.',
                            'Graph edges and story groupings show shared observed attributes, not proof of common control or attribution.',
                            'Incident records are displayed as separate context; a relationship is not asserted without matching evidence.']}
