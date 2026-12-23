# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Source self-test: checks each public data source the Investigation Engine depends on, using harmless known targets.

Uses the same Context (and therefore the same guards, timeouts and parsers) as a real investigation. Reports one of
'working', 'rate_limited', 'failed' or 'unexpected_reply' per source: a source that cannot be queried is reported as
failed, never as "nothing found". Nothing is stored. Passive only: it sends the known names below to the same
third-party services a real investigation uses, and contacts nothing you own.
"""
import json
import time
from concurrent.futures import ThreadPoolExecutor

import requests

from .core import DNSLookupFailed, utc
from .m04_ip_asn import cymru_name, parse_cymru, parse_rdap_ip
from .m06_subdomains import CRT_URL

PROBE_DOMAIN, PROBE_IP = 'example.org', '8.8.8.8'
CDX = 'https://web.archive.org/cdx/search/cdx?url=example.org&output=json&limit=1'


class Unexpected(Exception):
    """The source answered, but not in the shape the parsers expect."""


class Throttled(Exception):
    """The source asked us to slow down or is temporarily unavailable."""


def _json_ok(ctx, url, max_bytes=400_000, timeout=12):
    r = ctx.http_get(url, timeout=timeout, max_bytes=max_bytes)
    if r['status'] in (429, 503, 509):
        raise Throttled(f"HTTP {r['status']}: the service asked to slow down or is unavailable")
    if r['status'] != 200:
        raise RuntimeError(f"HTTP {r['status']}")
    try:
        return json.loads(r['text'] or 'null')
    except ValueError:
        raise Unexpected('the reply was not valid JSON')


def p_doh(ctx):
    res = ctx.dns(PROBE_DOMAIN, 'A')
    if res.get('status') == 0 and any(a['type'] == 1 for a in res.get('answers', [])):
        return f"{PROBE_DOMAIN} resolved"
    raise Unexpected(f"unexpected DNS status {res.get('status')} with no A record")


def p_rdap_domain(ctx):
    doc = _json_ok(ctx, f'https://rdap.org/domain/{PROBE_DOMAIN}')
    if isinstance(doc, dict) and str(doc.get('ldhName', '')).lower() == PROBE_DOMAIN:
        return 'registration record parsed'
    raise Unexpected('no ldhName in the record')


def p_rdap_ip(ctx):
    doc = _json_ok(ctx, f'https://rdap.org/ip/{PROBE_IP}', max_bytes=800_000)
    if isinstance(doc, dict) and parse_rdap_ip(doc).get('name'):
        return 'network record parsed'
    raise Unexpected('no network name in the record')


def p_cymru(ctx):
    recs = ctx.records(cymru_name(PROBE_IP), 'TXT')
    info = parse_cymru(recs[0]) if recs else None
    if info and info['asns']:
        return f"AS{info['asns'][0]} for {PROBE_IP}"
    raise Unexpected(f"could not parse: {(recs[0] if recs else 'empty answer')[:80]}")


def p_ct(ctx):
    rows = _json_ok(ctx, CRT_URL.format(d=PROBE_DOMAIN), max_bytes=1_500_000, timeout=25)
    if isinstance(rows, list) and rows:
        return f'{len(rows)} certificate rows read'
    raise Unexpected('empty or non-list reply')


def p_archive(ctx):
    rows = _json_ok(ctx, CDX)
    if isinstance(rows, list):
        return 'index reachable'
    raise Unexpected('reply was not a list')


def p_geo(ctx):
    if ctx.geo is None:
        raise Unexpected('no geolocation provider is configured')
    g = ctx.geo(PROBE_IP) or {}
    if g.get('available') and g.get('country'):
        return f"{g['country']} (may come from the 24 h shared cache)"
    raise RuntimeError(g.get('error') or 'no result')


def p_feed(ctx):
    rows = ctx.feodo() if ctx.feodo else None
    if rows:
        return f'{len(rows)} indicators (may come from the 5 min cache)'
    raise RuntimeError('feed unavailable or empty')


PROBES = [('doh', 'DNS over HTTPS (Cloudflare)', p_doh), ('rdap_domain', 'Domain registration data (RDAP)', p_rdap_domain),
          ('rdap_ip', 'IP network data (RDAP)', p_rdap_ip), ('cymru', 'IP to network (Team Cymru via DNS)', p_cymru),
          ('ct', 'Certificate Transparency (crt.sh)', p_ct), ('archive', 'Internet Archive history', p_archive),
          ('geo', 'IP location (shared provider)', p_geo), ('feed', 'Threat feed (Feodo Tracker)', p_feed)]


def _run_probe(ctx, pid, label, fn):
    t0 = time.perf_counter()
    try:
        status, detail = 'working', fn(ctx)
    except Throttled as exc:
        status, detail = 'rate_limited', str(exc)
    except Unexpected as exc:
        status, detail = 'unexpected_reply', str(exc)
    except requests.Timeout:
        status, detail = 'failed', 'timed out'
    except (requests.RequestException, DNSLookupFailed, ValueError, RuntimeError) as exc:
        status, detail = 'failed', str(exc)[:160] or type(exc).__name__
    except Exception as exc:                    # one broken probe must not hide the others
        status, detail = 'failed', f'{type(exc).__name__}: {str(exc)[:120]}'
    return {'id': pid, 'label': label, 'status': status, 'detail': detail, 'ms': round((time.perf_counter() - t0) * 1000)}


def run_selftest(ctx, workers=4):
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: _run_probe(ctx, *p), PROBES))
    count = {k: sum(r['status'] == k for r in results) for k in ('working', 'rate_limited', 'failed', 'unexpected_reply')}
    return {'checked_utc': utc(), 'probe_domain': PROBE_DOMAIN, 'probe_ip': PROBE_IP, 'results': results, 'summary': count,
            'note': 'Checks each public source with a harmless known domain and IP. "Failed" means the source could not be queried, not that nothing was found.'}
