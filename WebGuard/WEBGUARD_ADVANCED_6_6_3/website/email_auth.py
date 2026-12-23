# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Email spoofing protection check: SPF and DMARC records (passive, public DNS data).

The only network call is a DNS TXT lookup, made over HTTPS to a public resolver (DNS-over-HTTPS) with the
`requests` package WebGuard already uses, so there is no new dependency. The resolver sees the domain name
being asked about. A failed lookup is reported as "could not check", never as "no record".
Analysis is pure and testable with a fake `fetch_txt`.
"""
import ipaddress
import re

import requests

DOH_URL = 'https://cloudflare-dns.com/dns-query'
TIMEOUT = 6
# Minimal list of common two-part public suffixes so "shop.example.co.uk" is not reduced to "co.uk".
TWO_PART_SUFFIXES = {'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.jp', 'co.in', 'com.br',
                     'co.za', 'com.pk', 'com.mx', 'com.tr', 'com.sg', 'com.cn', 'co.kr'}
SPF_LOOKUP_MECHANISMS = ('include', 'a', 'mx', 'ptr', 'exists', 'redirect')


class LookupError_(Exception):
    """DNS could not be queried (network or resolver problem), as opposed to the name having no such record."""


def doh_fetch_txt(name, session=None):
    """Return the list of TXT strings at `name` ([] when the name or record does not exist). Raises LookupError_ on failure."""
    try:
        r = (session or requests).get(DOH_URL, params={'name': name, 'type': 'TXT'}, headers={'accept': 'application/dns-json'}, timeout=TIMEOUT)
        r.raise_for_status()
        data = r.json()
    except (requests.RequestException, ValueError) as exc:
        raise LookupError_(str(exc)[:160])
    status = data.get('Status')
    if status == 3:                       # NXDOMAIN
        return []
    if status != 0:
        raise LookupError_(f'resolver returned status {status}')
    out = []
    for ans in data.get('Answer') or []:
        if ans.get('type') == 16:
            out.append(join_txt(ans.get('data', '')))
    return out


def join_txt(raw):
    """A TXT answer may be several quoted chunks ("v=spf1 ..." "more"): join the chunks the way DNS clients do."""
    chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', raw)
    return ''.join(chunks) if chunks else raw.strip()


def candidate_domains(host):
    """The host, then each parent with at least two labels (stopping before a bare public suffix)."""
    host = host.lower().strip('.').strip('[]')
    try:
        ipaddress.ip_address(host)
        return []
    except ValueError:
        pass
    labels = host.split('.')
    out = []
    for i in range(len(labels) - 1):
        name = '.'.join(labels[i:])
        if name in TWO_PART_SUFFIXES:
            break
        out.append(name)
    return out


def analyze_spf(records):
    """records: TXT strings at one name. Returns None when there is no SPF record."""
    spf = [r for r in records if re.match(r'^\s*v=spf1(\s|$)', r, re.I)]
    if not spf:
        return None
    if len(spf) > 1:
        return {'record': spf[0], 'status': 'bad', 'findings': [('high', 'More than one SPF record is published, which makes SPF fail for receivers. Merge them into one.')], 'lookups': None}
    rec = spf[0].strip()
    terms = rec.split()[1:]
    findings, all_q, lookups = [], None, 0
    for t in terms:
        m = re.match(r'^([+\-~?])?([a-z]+)(?:[:=/].*)?$', t, re.I)
        if not m:
            continue
        q, mech = m.group(1) or '+', m.group(2).lower()
        if mech == 'all':
            all_q = q
        if mech in SPF_LOOKUP_MECHANISMS:
            lookups += 1
        if mech == 'ptr':
            findings.append(('low', 'The "ptr" mechanism is deprecated and slow; replace it with explicit ip4/ip6 or include entries.'))
    if all_q is None and not any(t.lower().startswith('redirect=') for t in terms):
        findings.append(('medium', 'The record has no "all" ending, so mail from unlisted servers is not told how to be treated.'))
    elif all_q == '+':
        findings.append(('high', '"+all" lets any server send mail as this domain. Use "-all" (or "~all" while testing).'))
    elif all_q == '?':
        findings.append(('medium', '"?all" is neutral and gives no protection. Use "-all" or "~all".'))
    elif all_q == '~':
        findings.append(('low', '"~all" (soft fail) is acceptable, but "-all" is stricter once you are sure every sender is listed.'))
    if lookups > 10:
        findings.append(('high', f'{lookups} lookup-causing entries are listed directly; SPF allows at most 10 in total, so receivers may reject it.'))
    elif lookups >= 8:
        findings.append(('low', f'{lookups} lookup-causing entries are listed directly; nested includes count too and the limit is 10.'))
    if len(rec) > 450:
        findings.append(('low', 'The record is long; very long TXT records can be truncated by some resolvers.'))
    status = 'bad' if any(s == 'high' for s, _ in findings) else 'weak' if any(s == 'medium' for s, _ in findings) else 'good'
    return {'record': rec, 'status': status, 'findings': findings, 'lookups': lookups, 'all': all_q}


def analyze_dmarc(records):
    dm = [r for r in records if re.match(r'^\s*v=DMARC1\s*(;|$)', r, re.I)]
    if not dm:
        return None
    if len(dm) > 1:
        return {'record': dm[0], 'status': 'bad', 'findings': [('high', 'More than one DMARC record is published; receivers ignore all of them.')], 'policy': None}
    rec = dm[0].strip()
    tags = {}
    for part in rec.split(';'):
        if '=' in part:
            k, v = part.split('=', 1)
            tags.setdefault(k.strip().lower(), v.strip())
    policy = (tags.get('p') or '').lower()
    findings = []
    if policy not in ('none', 'quarantine', 'reject'):
        findings.append(('high', 'The DMARC record has no valid "p=" policy, so it has no effect.'))
    elif policy == 'none':
        findings.append(('medium', 'Policy is "none": spoofed mail is only reported, not blocked. Move to "quarantine" then "reject" once reports look clean.'))
    elif policy == 'quarantine':
        findings.append(('low', 'Policy is "quarantine". "reject" gives the strongest protection once you are confident.'))
    sp = (tags.get('sp') or '').lower()
    if policy in ('quarantine', 'reject') and sp == 'none':
        findings.append(('medium', 'Subdomains are set to "sp=none", so spoofing subdomains is not blocked.'))
    pct = tags.get('pct')
    if pct is not None:
        try:
            if int(pct) < 100 and policy in ('quarantine', 'reject'):
                findings.append(('low', f'Only {int(pct)}% of failing mail has the policy applied (pct={int(pct)}).'))
        except ValueError:
            findings.append(('low', 'The pct= value is not a number and will be ignored.'))
    if not tags.get('rua'):
        findings.append(('low', 'No "rua=" address, so you will not receive reports showing who sends mail as this domain.'))
    status = 'bad' if any(s == 'high' for s, _ in findings) else 'weak' if any(s == 'medium' for s, _ in findings) else 'good'
    return {'record': rec, 'status': status, 'findings': findings, 'policy': policy or None}


def check_domain(host, fetch_txt=doh_fetch_txt):
    """Check SPF and DMARC for the site's hostname, falling back to parent domains (mail DNS usually sits on the registered domain)."""
    result = {'site': host, 'spf': None, 'spf_at': None, 'dmarc': None, 'dmarc_at': None, 'errors': []}
    cands = candidate_domains(host)
    if not cands:
        result['errors'].append('Not a domain name WebGuard can check (for example an IP address or single-label host).')
    for name in cands:
        try:
            spf = analyze_spf(fetch_txt(name))
        except LookupError_ as exc:
            result['errors'].append(f'SPF lookup for {name} failed: {exc}')
            break
        if spf:
            result['spf'], result['spf_at'] = spf, name
            break
    for name in cands:
        try:
            dmarc = analyze_dmarc(fetch_txt('_dmarc.' + name))
        except LookupError_ as exc:
            result['errors'].append(f'DMARC lookup for _dmarc.{name} failed: {exc}')
            break
        if dmarc:
            result['dmarc'], result['dmarc_at'] = dmarc, name
            break
    lookup_failed = bool(result['errors'])
    spf_s = None if result['spf'] is None and lookup_failed else ('missing' if result['spf'] is None else result['spf']['status'])
    dm_s = None if result['dmarc'] is None and lookup_failed else ('missing' if result['dmarc'] is None else result['dmarc']['status'])
    result['spf_status'], result['dmarc_status'] = spf_s, dm_s
    if spf_s is None or dm_s is None:
        result['verdict'] = 'unknown'
    elif spf_s == 'missing' and dm_s == 'missing':
        result['verdict'] = 'exposed'
    elif spf_s == 'good' and dm_s == 'good' and result['dmarc']['policy'] in ('quarantine', 'reject'):
        result['verdict'] = 'protected'
    else:
        result['verdict'] = 'partial'
    for key in ('spf', 'dmarc'):
        if result[key]:
            result[key]['findings'] = [{'severity': s, 'text': t} for s, t in result[key]['findings']]
    return result
