# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Security header fix generator (3.22): turns the headers a scan found MISSING into settings for your web server.

It only writes text. Nothing is sent to or changed on any server; you review it and paste it into your own configuration.
Every value written is a fixed constant from this file (never text from the scan or from the request), and the only scan-derived
text, the site name in a comment, is limited to hostname characters, so a hostile site can not inject configuration.
"""
import re
from xml.sax.saxutils import quoteattr

# key as stored by the scanner -> (header name, recommended value, why, caution)
HEADERS = {
    'strict-transport-security': ('Strict-Transport-Security', 'max-age=31536000',
                                  'Tells browsers to use HTTPS only for this site for a year.',
                                  'Only send over HTTPS. Add includeSubDomains or preload later, only when every subdomain works on HTTPS.'),
    'x-content-type-options': ('X-Content-Type-Options', 'nosniff',
                               'Stops browsers guessing a file type, which blocks some content-sniffing attacks.', ''),
    'referrer-policy': ('Referrer-Policy', 'strict-origin-when-cross-origin',
                        'Sends less of your page address to other sites.', ''),
    'permissions-policy': ('Permissions-Policy', 'camera=(), microphone=(), geolocation=()',
                           'Switches off powerful browser features your site does not use.',
                           'If a page uses the camera, microphone or location, remove that item.'),
    'content-security-policy': ('Content-Security-Policy-Report-Only',
                                "default-src 'self'; img-src 'self' data:; frame-ancestors 'self'; base-uri 'self'; form-action 'self'",
                                'A starter policy in report-only mode: it logs what it would block but blocks nothing yet.',
                                'Open the site with the browser console visible, fix what it reports (inline scripts and third-party hosts), then rename the header '
                                'to Content-Security-Policy to enforce it.'),
}
ORDER = ['strict-transport-security', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'content-security-policy']
SERVERS = {
    'nginx': ('nginx', 'webguard-headers-nginx.conf', 'Put these lines inside the server { } block for the site, then run nginx -t and reload nginx. '
              'add_header lines in a location block replace the ones inherited from the server block, so repeat them there if you use any.'),
    'apache': ('Apache 2.4', 'webguard-headers-apache.conf', 'Enable mod_headers (a2enmod headers), put this in the virtual host or .htaccess, then check the '
               'configuration and reload Apache.'),
    'iis': ('IIS (web.config)', 'webguard-headers-iis.web.config.txt', 'Merge the <customHeaders> entries into the <system.webServer><httpProtocol> section of the '
            'site\'s web.config. If a section already exists, add only the <add> lines.'),
    'caddy': ('Caddy', 'webguard-headers-caddy.txt', 'Put the header block inside the site block of your Caddyfile, then run caddy reload.'),
}
HOST = re.compile(r'[^A-Za-z0-9.\-:/\[\]]')


def guess_server(headers):
    """nginx / apache / iis / caddy from a saved Server header, or None. Only a hint."""
    server = str((headers or {}).get('server') or (headers or {}).get('Server') or '').lower()
    for key, needle in (('iis', 'microsoft-iis'), ('nginx', 'nginx'), ('apache', 'apache'), ('caddy', 'caddy')):
        if needle in server:
            return key
    return None


def missing_from_scan(scan):
    """-> {header key: pages missing it}, total pages with header data. scan = a saved scan dict."""
    pages = [p for p in (scan or {}).get('pages', []) if isinstance(p.get('security_headers'), dict) and p['security_headers']]
    counts = {}
    for p in pages:
        for key, ok in p['security_headers'].items():
            if key in HEADERS and not ok:
                counts[key] = counts.get(key, 0) + 1
    return counts, len(pages)


def _site_label(site):
    return HOST.sub('', str(site or ''))[:120] or 'your site'


def render(site, server, keys, https=True):
    """-> dict(filename, text, headers[], skipped[], notes[]). keys: scanner header keys to fix."""
    if server not in SERVERS:
        raise ValueError('Choose one of: ' + ', '.join(SERVERS) + '.')
    chosen, skipped = [], []
    for key in ORDER:
        if key not in keys:
            continue
        name, value, why, caution = HEADERS[key]
        if key == 'strict-transport-security' and not https:
            skipped.append({'name': name, 'reason': 'The scanned address uses http. Browsers ignore this header over plain HTTP, so set up HTTPS first.'})
            continue
        chosen.append({'key': key, 'name': name, 'value': value, 'why': why, 'caution': caution})
    label, fname, how = SERVERS[server][0], SERVERS[server][1], SERVERS[server][2]
    head = [f'WebGuard header fix for {_site_label(site)} ({label}).', 'Review before use: WebGuard did not apply this.']
    if server == 'nginx':
        body = [f'add_header {h["name"]} "{h["value"]}" always;' for h in chosen]
        text = '\n'.join(f'# {l}' for l in head) + '\n' + '\n'.join(body) + '\n'
    elif server == 'apache':
        body = ['<IfModule mod_headers.c>'] + [f'    Header always set {h["name"]} "{h["value"]}"' for h in chosen] + ['</IfModule>']
        text = '\n'.join(f'# {l}' for l in head) + '\n' + '\n'.join(body) + '\n'
    elif server == 'caddy':
        body = ['header {'] + [f'    {h["name"]} "{h["value"]}"' for h in chosen] + ['}']
        text = '\n'.join(f'# {l}' for l in head) + '\n' + '\n'.join(body) + '\n'
    else:   # iis
        adds = [f'        <add name={quoteattr(h["name"])} value={quoteattr(h["value"])} />' for h in chosen]
        text = ('<?xml version="1.0" encoding="UTF-8"?>\n<!-- ' + ' '.join(head).replace('--', '-') + ' -->\n<configuration>\n  <system.webServer>\n    <httpProtocol>\n'
                '      <customHeaders>\n' + '\n'.join(adds) + '\n      </customHeaders>\n    </httpProtocol>\n  </system.webServer>\n</configuration>\n')
    if not chosen:
        text = '# Nothing to add: no missing headers that WebGuard can fix for this site.\n'
    notes = [how] + [h['caution'] for h in chosen if h['caution']]
    return {'filename': fname, 'server': server, 'server_label': label, 'text': text, 'headers': chosen, 'skipped': skipped, 'notes': notes}
