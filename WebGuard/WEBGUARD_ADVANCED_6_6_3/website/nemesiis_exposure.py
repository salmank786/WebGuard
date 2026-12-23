# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""NemesIIS exposure check (3.21): which of your sites look like IIS / ASP.NET (.NET Framework) from headers WebGuard already saved.

Read-only and passive: it only reads saved scan pages and monitor snapshots. It sends no requests.
Headers are a hint, not proof: they can be removed, changed or hidden by a CDN. "Not IIS" from headers does not prove a site is safe.
"""
from datetime import datetime, timezone
from urllib.parse import urlsplit

FINGERPRINT_HEADERS = ('server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version')
CDN_MARKERS = ('cloudflare', 'cloudfront', 'akamai', 'fastly', 'sucuri', 'imperva', 'incapsula', 'azure front door', 'varnish')
ASPNET_COOKIES = ('asp.net_sessionid', '.aspxauth', '__requestverificationtoken', '.aspnet.applicationcookie')
VERDICTS = {  # rank, label, advice
    'likely': (4, 'Likely IIS / ASP.NET', 'Check this server has Microsoft\'s .NET Framework security update, then run the NemesIIS log check on it.'),
    'possible': (3, 'Possibly IIS / ASP.NET', 'Ask whoever runs this server whether it uses IIS with .NET Framework.'),
    'hidden': (2, 'Hidden behind a CDN', 'The real server is not visible. Check with the host or the server owner.'),
    'unknown': (1, 'Unknown', 'No server header was found. The server may hide it; ask whoever runs it.'),
    'not_iis': (0, 'Not IIS by headers', 'Headers point to another web server. Headers can be changed, so this is a hint, not proof.'),
}


# When pages of one site disagree, the most specific signal wins (any header beats none).
STRENGTH = {'likely': 4, 'possible': 3, 'hidden': 2, 'not_iis': 1, 'unknown': 0}
MONITOR_PENDING = 'Filled in after the next monitor check (WebGuard 3.21 started saving server headers).'


def _clip(v, n=120):
    v = str(v)
    return v if len(v) <= n else v[:n] + '…'


def classify(headers):
    """Return (verdict, evidence list) for one set of response headers."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items() if v is not None}
    server, powered = h.get('server', ''), h.get('x-powered-by', '')
    cookies = h.get('set-cookie', '').lower()
    ev = [f'{k}: {_clip(h[k])}' for k in FINGERPRINT_HEADERS if h.get(k)]
    cookie_hits = [c for c in ASPNET_COOKIES if c in cookies]
    ev += [f'cookie: {c}' for c in cookie_hits]
    if 'microsoft-iis' in server.lower() or 'x-aspnet-version' in h or 'x-aspnetmvc-version' in h:
        return 'likely', ev
    if 'asp.net' in powered.lower() or cookie_hits:
        return 'possible', ev
    if any(m in server.lower() for m in CDN_MARKERS):
        return 'hidden', ev
    if server:
        return 'not_iis', ev
    return 'unknown', ev


def site_key(url):
    p = urlsplit(url or '')
    return (p.hostname or url or '').lower() + (f':{p.port}' if p.port else '')


def assess(scans=(), monitor_snaps=()):
    """scans: [{'base_url', 'started_utc', 'pages': [{'url', 'headers'}]}]; monitor_snaps: [(url, snapshot dict)].
    Returns one row per site, worst verdict first."""
    sites = {}

    def take(url, headers, source, when):
        key = site_key(url)
        if not key:
            return
        verdict, ev = classify(headers)
        row = sites.setdefault(key, {'site': key, 'verdict': None, 'evidence': [], 'sources': [], 'seen_utc': '', 'pending': False})
        if source not in row['sources']:
            row['sources'].append(source)
        if when and when > row['seen_utc']:
            row['seen_utc'] = when
        if row['verdict'] is None or STRENGTH[verdict] > STRENGTH[row['verdict']] or (verdict == row['verdict'] and not row['evidence']):
            row['verdict'], row['evidence'] = verdict, ev[:6]
        return row

    for sc in scans:
        for page in (sc.get('pages') or [])[:50]:
            take(page.get('final_url') or page.get('url') or sc.get('base_url'), page.get('headers'), 'scan', sc.get('started_utc', ''))
    for url, snap in monitor_snaps:
        if snap and snap.get('up') and snap.get('server_info') is not None:
            ts = snap.get('ts')
            when = datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ') if isinstance(ts, (int, float)) else str(ts or '')
            take(url, snap['server_info'], 'monitor', when)
        else:
            take(url, {}, 'monitor', '')['pending'] = bool(snap and snap.get('up'))
    out = []
    for row in sites.values():
        rank, label, advice = VERDICTS[row['verdict']]
        if row['verdict'] == 'unknown' and row.pop('pending') and row['sources'] == ['monitor']:
            advice = MONITOR_PENDING
        row.pop('pending', None)
        out.append({**row, 'rank': rank, 'label': label, 'advice': advice})
    out.sort(key=lambda r: (-r['rank'], r['site']))
    return out
