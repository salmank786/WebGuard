# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""OSINT link map: the assets of ONE investigated domain and how they connect, with the evidence behind every link.

Built only from saved Investigation Engine cases (and, optionally, cached IP network lookups); nothing is fetched here.
Nodes are organisation assets: the domain, hostnames (subdomains, mail, nameservers, external CNAME targets), IP addresses,
networks (ASN), registrar, certificate and mail-policy records. Countries are attributes of IPs and networks shown as flags,
never nodes. People, usernames and profiles are deliberately out of scope.

Every edge carries a confidence class and its evidence (source, module, case, time, detail):
  confirmed - read directly from a record or log (DNS, RDAP, certificate logs, Team Cymru, TLS handshake);
  inferred  - derived by reasoning from two or more records (for example two hosts in the same network);
  similar   - name similarity only (reserved; nothing in the current evidence produces it).
A link is a lead, not proof of ownership or control. Per module the newest clean result is authoritative, and a newer
partial result never replaces an earlier clean one (a failed lookup is not evidence of change).
"""
import re
from itertools import combinations

from .country_names import COUNTRY_NAMES

CONF_ORDER = {'confirmed': 3, 'inferred': 2, 'similar': 1}
RISK_ORDER = {'high': 3, 'medium': 2, 'low': 1, None: 0}
MAX_HOSTS = 40
MAX_INFERRED = 12
TYPE_PRIORITY = ('mail', 'nameserver', 'subdomain', 'external')


def _host(value):
    return str(value or '').strip().lower().rstrip('.')


def _cc(code):
    code = str(code or '').strip().upper()
    return code if len(code) == 2 and code.isalpha() else None


def authoritative(cases):
    """{module: (case, result)} for the given cases (newest first): newest clean result, else newest partial."""
    best = {}
    for case in cases or []:
        for res in case.get('results', []):
            mod = res.get('module')
            if res.get('status') not in ('ok', 'partial') or not mod:
                continue
            cur = best.get(mod)
            if cur is None or (cur[1]['status'] != 'ok' and res['status'] == 'ok'):
                best[mod] = (case, res)
    return best


class _Graph:
    def __init__(self, root):
        self.root, self.nodes, self.edges = root, {}, {}

    def node(self, nid, ntype, label, sub=''):
        n = self.nodes.get(nid)
        if n is None:
            n = self.nodes[nid] = {'id': nid, 'type': ntype, 'label': label, 'sub': sub, 'roles': [], 'risk': None, 'flags': [],
                                   'registry_country': None, 'location_country': None, 'country_code': None, 'country_name': None,
                                   'country_source': None, 'evidence': []}
        elif sub and not n['sub']:
            n['sub'] = sub
        return n

    def role(self, nid, role):
        n = self.nodes[nid]
        if role not in n['roles']:
            n['roles'].append(role)

    def flag(self, nid, flag, risk=None):
        n = self.nodes[nid]
        if flag not in n['flags']:
            n['flags'].append(flag)
        if RISK_ORDER[risk] > RISK_ORDER[n['risk']]:
            n['risk'] = risk

    def country(self, nid, code, kind):
        code = _cc(code)
        if code:
            self.nodes[nid]['location_country' if kind == 'location' else 'registry_country'] = code

    def evidence(self, nid, item):
        n = self.nodes[nid]
        if item not in n['evidence']:
            n['evidence'].append(item)

    def edge(self, src, dst, relation, label, confidence, item):
        eid = f'{src}|{dst}|{relation}'
        e = self.edges.get(eid)
        if e is None:
            e = self.edges[eid] = {'id': eid, 'source': src, 'target': dst, 'relation': relation, 'label': label, 'confidence': confidence, 'evidence': []}
        elif CONF_ORDER[confidence] > CONF_ORDER[e['confidence']]:
            e['confidence'] = confidence
        if item not in e['evidence']:
            e['evidence'].append(item)
        return e


def _ev(case, res, detail, source=None):
    srcs = res.get('sources') or []
    return {'source': source or (srcs[0] if srcs else res.get('title') or res.get('module')), 'module': res.get('module'),
            'case_id': case.get('case_id'), 'observed_utc': case.get('finished_utc') or case.get('created_utc'), 'detail': detail}


def _host_node(g, name, root, role):
    nid = f'host:{name}'
    g.node(nid, 'external', name)
    g.role(nid, role)
    return nid


def build_graph(cases, ip_infos=None):
    """cases: saved case dicts for ONE domain target, newest first. ip_infos: cached attacker_networks-style records by IP."""
    cases = [c for c in cases or [] if (c.get('target') or {}).get('kind') == 'domain']
    if not cases:
        return {'nodes': [], 'edges': [], 'summary': {'nodes': 0, 'edges': 0}, 'target': None, 'cases_used': [], 'note': NOTE}
    root = cases[0]['target']['value'].lower()
    g = _Graph(root)
    rid = f'domain:{root}'
    g.node(rid, 'domain', root)
    used = authoritative(cases)

    def ip_node(ip):
        nid = f'ip:{ip}'
        g.node(nid, 'ip', ip)
        return nid

    # ---- DNS
    if 'dns' in used:
        case, res = used['dns']
        d = res.get('data') or {}
        recs = d.get('records') or {}
        for rtype in ('A', 'AAAA'):
            for ip in recs.get(rtype) or []:
                g.edge(rid, ip_node(ip), f'{rtype} record', f'{rtype} record', 'confirmed', _ev(case, res, f'{root} {rtype} {ip}'))
        for ns in recs.get('NS') or []:
            h = _host(ns)
            if h:
                nid = _host_node(g, h, root, 'nameserver')
                g.edge(rid, nid, 'NS record', 'NS record', 'confirmed', _ev(case, res, f'{root} NS {h}'))
        for mx in recs.get('MX') or []:
            parts = str(mx).split()
            h = _host(parts[-1]) if parts else ''
            if h:
                nid = _host_node(g, h, root, 'mail')
                g.edge(rid, nid, 'MX record', 'MX record', 'confirmed', _ev(case, res, f'{root} MX {mx}'))
        for cn in d.get('cname') or []:
            h = _host(cn)
            if h:
                nid = _host_node(g, h, root, 'external')
                g.edge(rid, nid, 'CNAME record', 'CNAME record', 'confirmed', _ev(case, res, f'{root} CNAME {h}'))

    # ---- subdomains (certificate logs + target DNS)
    hidden = 0
    if 'subdomains' in used:
        case, res = used['subdomains']
        d = res.get('data') or {}
        rows = {r['name']: r for r in d.get('resolved') or [] if r.get('name')}
        names = list(d.get('names') or [])
        for n in rows:
            if n not in names:
                names.append(n)
        order = sorted(names, key=lambda n: (not rows.get(n, {}).get('takeover_candidate'), rows.get(n, {}).get('state') != 'resolves', n))
        hidden = max(0, len(order) - MAX_HOSTS)
        for name in order[:MAX_HOSTS]:
            row = rows.get(name)
            nid = _host_node(g, name, root, 'subdomain')
            g.nodes[nid]['sub'] = {'resolves': 'resolves', 'nxdomain': 'does not exist (NXDOMAIN)', 'no_address': 'no address record',
                                   'lookup_failed': 'lookup failed', None: 'not resolved (not checked)'}.get(row['state'] if row else None, '')
            g.edge(rid, nid, 'subdomain', 'listed in certificate logs', 'confirmed', _ev(case, res, f'{name} appears in Certificate Transparency or the target MX/NS records', 'crt.sh'))
            if not row:
                continue
            for ip in row.get('ips') or []:
                g.edge(nid, ip_node(ip), 'A record', 'A record', 'confirmed', _ev(case, res, f'{name} A {ip}', 'cloudflare-dns.com (DNS-over-HTTPS)'))
            if row.get('cname'):
                cid = _host_node(g, _host(row['cname']), root, 'external')
                g.edge(nid, cid, 'CNAME record', 'CNAME record' + (' (target not resolving)' if row.get('takeover_candidate') else ''), 'confirmed',
                       _ev(case, res, f"{name} CNAME {row['cname']}", 'cloudflare-dns.com (DNS-over-HTTPS)'))
                if row.get('takeover_candidate'):
                    g.flag(nid, 'takeover_candidate', 'high')
                    g.flag(cid, 'takeover_candidate', 'high')
                    g.evidence(nid, _ev(case, res, 'CNAME points to a service often used for takeovers and the target does not resolve. A lead to confirm, not proof.'))

    # ---- registrar + RDAP nameservers
    if 'whois' in used:
        case, res = used['whois']
        d = res.get('data') or {}
        if d.get('registrar'):
            nid = f"registrar:{d['registrar']}"
            g.node(nid, 'registrar', str(d['registrar']))
            g.edge(rid, nid, 'registrar', 'registrar (RDAP)', 'confirmed', _ev(case, res, f"RDAP lists {d['registrar']} as registrar"))
        for ns in d.get('nameservers') or []:
            h = _host(ns)
            if h:
                nid = _host_node(g, h, root, 'nameserver')
                g.edge(rid, nid, 'NS record', 'NS record', 'confirmed', _ev(case, res, f'RDAP delegation lists {h}'))

    # ---- IP networks and countries
    def attach_network(ip, asn, as_name, prefix, country, shared, ptr, case_res_ev):
        nid = ip_node(ip)
        g.country(nid, country, 'registry')
        if ptr:
            g.nodes[nid]['sub'] = 'rDNS ' + ', '.join(ptr[:1])
        if asn:
            aid = f'asn:{asn}'
            g.node(aid, 'network', f'AS{asn}', as_name or '')
            g.country(aid, country, 'registry')
            if shared:
                g.flag(aid, 'hosting_network')
                g.nodes[aid]['sub'] = f"{as_name or ''} ({shared})".strip()
            g.edge(nid, aid, 'origin ASN', 'origin ASN' + (f' · {prefix}' if prefix else ''), 'confirmed', case_res_ev)

    if 'ip_asn' in used:
        case, res = used['ip_asn']
        for row in (res.get('data') or {}).get('ips', []):
            asns = row.get('asns') or []
            names = row.get('as_names') or {}
            asn = asns[0] if asns else None
            attach_network(row.get('ip'), asn, (names.get(asn) or names.get(str(asn))) if asn else None, row.get('prefix'), row.get('country'),
                           row.get('shared_infrastructure'), row.get('ptr'), _ev(case, res, f"{row.get('ip')} originates from AS{asn} ({row.get('prefix')})"))
    if 'geo' in used:
        for loc in (used['geo'][1].get('data') or {}).get('locations', []):
            if loc.get('ip') and f"ip:{loc['ip']}" in g.nodes:
                g.country(f"ip:{loc['ip']}", loc.get('country_code'), 'location')
                g.evidence(f"ip:{loc['ip']}", _ev(*used['geo'], f"Approximate location: {', '.join(x for x in (loc.get('city'), loc.get('country')) if x)}. IP location is approximate."))
    have_asn = {e['source'] for e in g.edges.values() if e['relation'] == 'origin ASN'}
    for nid in [n for n in list(g.nodes) if n.startswith('ip:') and n not in have_asn]:
        info = (ip_infos or {}).get(nid[3:])
        if info and info.get('resolved'):
            ev = {'source': 'Team Cymru via DNS-over-HTTPS (separate network lookup)', 'module': 'ip_asn', 'case_id': None, 'observed_utc': info.get('looked_up_utc'),
                  'detail': f"{nid[3:]} originates from AS{info.get('asn')} ({info.get('prefix')})"}
            attach_network(nid[3:], info.get('asn'), info.get('as_name'), info.get('prefix'), info.get('country'), info.get('shared_infrastructure'), info.get('ptr'), ev)
            if info.get('location'):
                g.evidence(nid, dict(ev, detail='Approximate location: ' + ', '.join(x for x in (info['location'].get('city'), info['location'].get('country')) if x)))

    # ---- mail policy
    if 'email' in used:
        case, res = used['email']
        d = res.get('data') or {}
        dm = d.get('dmarc')
        pol = (re.search(r'\bp=([a-z]+)', str(dm), re.I) or [None, None])[1] if dm else None
        label = f'DMARC: p={pol.lower()}' if pol else ('DMARC: present' if dm else 'DMARC: missing')
        pid = 'policy:dmarc'
        g.node(pid, 'policy', label)
        if not dm or (pol and pol.lower() == 'none'):
            g.flag(pid, 'weak_policy', 'medium')
        g.edge(rid, pid, 'TXT record' if dm else 'absent', '_dmarc TXT record' if dm else 'no DMARC record found', 'confirmed',
               _ev(case, res, f'DMARC record: {dm}' if dm else 'No DMARC record was found at _dmarc.' + root))
        sp = d.get('spf')
        sid = 'policy:spf'
        g.node(sid, 'policy', 'SPF: present' if sp else 'SPF: missing')
        if not sp:
            g.flag(sid, 'weak_policy', 'medium')
        g.edge(rid, sid, 'TXT record' if sp else 'absent', 'SPF TXT record' if sp else 'no SPF record found', 'confirmed',
               _ev(case, res, f'SPF record: {sp}' if sp else 'No SPF record was found'))

    # ---- certificate (only present if the user ran the contact-target TLS module with authorisation)
    if 'tls' in used:
        case, res = used['tls']
        d = res.get('data') or {}
        fp = d.get('sha256_fingerprint')
        if fp:
            cid = f'cert:{fp[:12]}'
            g.node(cid, 'certificate', d.get('issuer') or 'Certificate', f"expires {str(d.get('not_after', ''))[:10]} ({d.get('days_remaining')} d)")
            if isinstance(d.get('days_remaining'), int) and d['days_remaining'] <= 30:
                g.flag(cid, 'expiring_cert', 'medium')
            g.edge(rid, cid, 'certificate', 'presents certificate (TLS handshake)', 'confirmed', _ev(case, res, f"SHA-256 {fp[:16]}…, issuer {d.get('issuer')}"))

    # ---- node types
    for nid, n in g.nodes.items():
        if nid.startswith('host:'):
            n['type'] = next((t for t in TYPE_PRIORITY if t in n['roles']), 'external')
            if n['type'] == 'external' and (nid[5:] == root or nid[5:].endswith('.' + root)):
                n['type'] = 'subdomain'

    # ---- inferred links: hosts in the same network that share no IP
    host_asn, host_ips = {}, {}
    ip_asn = {e['source']: e['target'] for e in g.edges.values() if e['relation'] == 'origin ASN'}
    for e in g.edges.values():
        if e['relation'] in ('A record', 'AAAA record') and e['target'] in ip_asn:
            host_ips.setdefault(e['source'], set()).add(e['target'])
            host_asn.setdefault(ip_asn[e['target']], set()).add(e['source'])
    made = 0
    for asn_id, hosts in sorted(host_asn.items(), key=lambda kv: -len(kv[1])):
        for a, b in combinations(sorted(hosts)[:4], 2):
            if made >= MAX_INFERRED or host_ips[a] & host_ips[b]:
                continue
            ev = {'source': 'derived from two origin-ASN records', 'module': 'graph', 'case_id': None, 'observed_utc': None,
                  'detail': f"Both hosts resolve into {g.nodes[asn_id]['label']}. Many unrelated customers can share one network, so this does not show common ownership."}
            g.edge(a, b, 'same network', 'same hosting network (inferred)', 'inferred', ev)
            made += 1

    # ---- countries, output
    for n in g.nodes.values():
        n['country_code'] = n['location_country'] or n['registry_country']
        n['country_source'] = 'approximate location' if n['location_country'] else ('registry' if n['registry_country'] else None)
        n['country_name'] = COUNTRY_NAMES.get(n['country_code']) if n['country_code'] else None
    nodes = sorted(g.nodes.values(), key=lambda n: (n['type'] != 'domain', n['type'], n['label']))
    edges = sorted(g.edges.values(), key=lambda e: e['id'])
    flags = {}
    for n in nodes:
        if n['type'] in ('ip', 'network') and n['country_code']:
            flags.setdefault(n['country_code'], {'code': n['country_code'], 'name': n['country_name'], 'nodes': 0})['nodes'] += 1
    by_type = {}
    for n in nodes:
        by_type[n['type']] = by_type.get(n['type'], 0) + 1
    by_conf = {}
    for e in edges:
        by_conf[e['confidence']] = by_conf.get(e['confidence'], 0) + 1
    ips = [n['id'] for n in nodes if n['type'] == 'ip']
    summary = {'nodes': len(nodes), 'edges': len(edges), 'by_type': by_type, 'by_confidence': by_conf, 'hidden_hosts': hidden,
               'countries': sorted(flags.values(), key=lambda c: -c['nodes']), 'ips_without_network': sum(1 for i in ips if i not in ip_asn), 'ips_without_network_list': [i[3:] for i in ips if i not in ip_asn][:50],
               'risks': sum(1 for n in nodes if n['risk'])}
    used_cases = {}
    for mod, (case, _res) in used.items():
        used_cases.setdefault(case.get('case_id'), {'case_id': case.get('case_id'), 'created_utc': case.get('created_utc'), 'modules': []})['modules'].append(mod)
    return {'target': root, 'nodes': nodes, 'edges': edges, 'summary': summary, 'cases_used': sorted(used_cases.values(), key=lambda c: str(c['created_utc'])),
            'note': NOTE}


NOTE = ('Assets of one organisation only (domains, hosts, IPs, networks, certificates, mail records). Every link carries its evidence and a confidence class; '
        'a link is a lead, not proof of ownership or control. Country flags show the registry country of an IP block or the approximate location of an IP, never a person.')
