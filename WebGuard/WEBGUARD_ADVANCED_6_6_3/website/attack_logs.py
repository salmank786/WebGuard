# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Live attack view built from your own web-server access logs (standard library only).

WebGuard reads log files you point it at (Apache/Nginx "common"/"combined" format, IIS W3C, Cloudflare Logpush JSON Lines and custom JSON Lines), recognises
attack-like requests with fixed, explainable rules, and keeps a rolling in-memory picture of them. Nothing is
simulated: every event is a line that exists in your log. Only parsed fields (IP, time, method, path, status,
user agent) are kept; raw lines are not stored or returned. A match means "this request looks like an attack
attempt", not that it succeeded: check the status code (200 on an attack path deserves a closer look).
Public source IPs may be looked up for approximate location by an injected function (WebGuard uses ipwho.is).
"""
import glob
import ipaddress
import json
from datetime import datetime, timezone
import os
import queue
import re
import threading
import time
from collections import Counter, deque
from urllib.parse import unquote

MAX_SOURCES = 10
MAX_FILES = 10
BOOTSTRAP_BYTES = 2_000_000          # on first read of a file, only the newest ~2 MB is replayed
MAX_READ_BYTES = 4_000_000           # per file per poll
MAX_EVENTS = 5000
REPLAY_SECONDS = 600                 # events older than this at ingest are history, not "live"
BRUTE_COUNT, BRUTE_WINDOW = 8, 60    # POSTs to a login-like path from one IP
SCAN_COUNT, SCAN_WINDOW = 15, 60     # 404 responses to one IP
MONTHS = {m: i for i, m in enumerate(('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'), 1)}
SEV_RANK = {'low': 1, 'medium': 2, 'high': 3}

COMBINED = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')
REQUEST = re.compile(r'^(\S+) (.*?)(?: HTTP/\d(?:\.\d)?)?$')
STAMP = re.compile(r'^(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?: ([+-])(\d{2})(\d{2}))?')
LOGIN_PATH = re.compile(r'/(wp-login\.php|xmlrpc\.php|login|signin|sign-in|admin|administrator|user/login|auth|account/login)\b', re.I)

# (type, severity, compiled pattern applied to the URL-decoded path+query)
URL_RULES = [(t, s, re.compile(p, re.I)) for t, s, p in (
    ('sql_injection', 'high', r"union[\s+/*]+(all[\s+/*]+)?select|\bor\b[\s+]*['\"]?1['\"]?\s*=\s*['\"]?1|information_schema|\bsleep\(\s*\d|waitfor\s+delay|extractvalue\(|updatexml\(|;\s*(drop|insert|update|delete)\s"),
    ('xss', 'medium', r"<\s*script|javascript:|\bon(error|load|mouseover)\s*=|<\s*img[^>]+src|alert\("),
    ('path_traversal', 'high', r"\.\./|\.\.\\|/etc/passwd|/windows/win\.ini|boot\.ini"),
    ('command_injection', 'high', r";\s*(cat|ls|wget|curl|id|whoami|uname)\b|\|\s*(cat|wget|curl|sh|bash)\b|\$\{jndi:|/bin/(ba)?sh|cmd\.exe|powershell|\$\(|`"),
    ('sensitive_file_probe', 'medium', r"/\.env|/\.git(/|$)|/\.svn|/\.aws|/\.ds_store|/\.htpasswd|/wp-config|/config\.(php|json|ya?ml)|/phpinfo|/phpmyadmin|/pma/|/backup\.(zip|sql|tar)|/dump\.sql|/server-status|/actuator|/id_rsa|/cgi-bin/|/vendor/phpunit|/boaform|/shell\.php|/c99|eval-stdin"),
)]
SCANNER_UA = re.compile(r'sqlmap|nikto|nmap|masscan|zgrab|nuclei|acunetix|nessus|openvas|dirbuster|gobuster|wpscan|havij|burpsuite|\bffuf\b|feroxbuster|whatweb|metasploit', re.I)
LABELS = {'sql_injection': 'SQL injection', 'xss': 'Cross-site scripting', 'path_traversal': 'Path traversal',
          'command_injection': 'Command injection', 'sensitive_file_probe': 'Sensitive file probe',
          'scanner_tool': 'Scanner tool', 'brute_force': 'Login brute force', 'directory_scan': 'Directory scanning'}


# ------------------------------------------------------------------ parsing
def _epoch_combined(text):
    m = STAMP.match(text)
    if not m or m.group(2).capitalize() not in MONTHS:
        return None
    import calendar
    d, mon, y, hh, mm, ss = int(m.group(1)), MONTHS[m.group(2).capitalize()], int(m.group(3)), int(m.group(4)), int(m.group(5)), int(m.group(6))
    try:
        t = calendar.timegm((y, mon, d, hh, mm, ss))
    except (ValueError, OverflowError):
        return None
    if m.group(7):
        off = int(m.group(8)) * 3600 + int(m.group(9)) * 60
        t -= off if m.group(7) == '+' else -off
    return t


def _epoch_iis(date, clock):
    import calendar
    try:
        y, mo, d = (int(x) for x in date.split('-'))
        hh, mm, ss = (int(x) for x in clock.split(':')[:3])
        return calendar.timegm((y, mo, d, hh, mm, ss))
    except (ValueError, TypeError):
        return None


class LineParser:
    """Parses one file's lines; remembers the IIS #Fields header."""
    def __init__(self):
        self.fields = None

    def parse(self, line):
        line = line.rstrip('\r\n')
        if not line:
            return None
        # Cloudflare Logpush NDJSON and the documented WebGuard custom JSON schema.
        # No raw log line is retained; only the normalised request fields leave this parser.
        if line.startswith('{'):
            try:
                row = json.loads(line)
            except (ValueError, TypeError):
                return None
            if not isinstance(row, dict):
                return None
            def pick(*names):
                for name in names:
                    value = row.get(name)
                    if value not in (None, ''):
                        return value
                    # Accept case-insensitive custom field names.
                    for key, candidate in row.items():
                        if str(key).lower() == name.lower() and candidate not in (None, ''):
                            return candidate
                return None
            ip = pick('ClientIP', 'clientIP', 'client_ip', 'ip', 'remote_addr', 'c-ip', 'source_ip')
            raw_ts = pick('EdgeStartTimestamp', 'Datetime', 'timestamp', 'time', 'ts', '@timestamp', 'date')
            try:
                if isinstance(raw_ts, (int, float)):
                    ts = float(raw_ts)
                    if ts > 10**15: ts /= 1_000_000_000
                    elif ts > 10**12: ts /= 1000
                else:
                    value = str(raw_ts or '').strip().replace('Z', '+00:00')
                    ts = datetime.fromisoformat(value).replace(tzinfo=timezone.utc).timestamp() if value and datetime.fromisoformat(value).tzinfo is None else datetime.fromisoformat(value).timestamp()
            except (ValueError, TypeError, OverflowError):
                ts = None
            method = pick('ClientRequestMethod', 'method', 'cs-method', 'request_method')
            path = pick('ClientRequestURI', 'ClientRequestPath', 'cs-uri-stem', 'path', 'uri', 'request_uri')
            status = pick('EdgeResponseStatus', 'OriginResponseStatus', 'status', 'sc-status', 'status_code', 'http_status')
            ua = pick('ClientRequestUserAgent', 'user_agent', 'ua', 'cs(User-Agent)') or ''
            if ip and ts is not None and path is not None and str(status).isdigit():
                return {'ip': str(ip), 'ts': float(ts), 'method': str(method or 'GET')[:10].upper(),
                        'path': str(path)[:4000], 'status': int(status), 'ua': str(ua)[:500]}
            return None
        if line.startswith('#'):
            if line.lower().startswith('#fields:'):
                self.fields = line[8:].split()
            return None
        m = COMBINED.match(line)
        if m:
            rm = REQUEST.match(m.group(3))                 # spaces inside the URL are kept (attackers send them raw)
            method, path = (rm.group(1), rm.group(2)) if rm else ('-', m.group(3))
            ts = _epoch_combined(m.group(2))
            if ts is None:
                return None
            return {'ip': m.group(1), 'ts': ts, 'method': method[:10], 'path': path, 'status': int(m.group(4)), 'ua': m.group(7) or ''}
        if self.fields:
            parts = line.split(' ')
            if len(parts) == len(self.fields):
                row = dict(zip(self.fields, parts))
                ip, ts = row.get('c-ip'), _epoch_iis(row.get('date'), row.get('time'))
                if ip and ts is not None and row.get('sc-status', '').isdigit():
                    stem, query = row.get('cs-uri-stem', '-'), row.get('cs-uri-query', '-')
                    return {'ip': ip, 'ts': ts, 'method': row.get('cs-method', '-')[:10], 'path': stem + ('?' + query if query not in ('-', '') else ''),
                            'status': int(row['sc-status']), 'ua': row.get('cs(User-Agent)', '').replace('+', ' ')}
        return None


def classify(rec):
    """Attack types for one request: [(type, severity)]. Empty list means nothing suspicious in the request itself."""
    text = unquote(unquote(rec['path']))[:2000]
    hits = []
    for name, sev, pat in URL_RULES:
        if pat.search(text):
            hits.append((name, sev))
    if SCANNER_UA.search(rec.get('ua') or ''):
        hits.append(('scanner_tool', 'medium'))
    return hits


# ------------------------------------------------------------------ reading files

def detect_log_format(path):
    """Identify supported access-log formats from real file content, without changing it."""
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as fh:
            for line in fh:
                line = line.strip()
                # IIS writes #Software, #Version and #Date before #Fields.
                if not line or (line.startswith('#') and not line.lower().startswith('#fields:')):
                    continue
                if line.lower().startswith('#fields:'):
                    fields = line[8:].lower().split()
                    return 'IIS W3C' if {'date', 'time', 'c-ip', 'cs-uri-stem', 'sc-status'} <= set(fields) else 'W3C (unsupported fields)'
                if line.startswith('{'):
                    try:
                        row = json.loads(line)
                    except ValueError:
                        return 'JSON (invalid first record)'
                    keys = {str(k).lower() for k in row} if isinstance(row, dict) else set()
                    if {'clientip', 'edgestarttimestamp', 'clientrequesturi'} <= keys:
                        return 'Cloudflare Logpush JSON'
                    if (keys & {'ip', 'client_ip', 'remote_addr', 'source_ip'}) and (keys & {'timestamp', 'time', 'ts', '@timestamp', 'datetime'}) and (keys & {'path', 'uri', 'request_uri', 'clientrequesturi'}):
                        return 'Custom JSON access log'
                    return 'JSON (unrecognised schema)'
                if COMBINED.match(line):
                    return 'Apache/Nginx combined'
                return 'Unknown format'
    except OSError:
        return 'Unreadable'
    return 'Empty / waiting for log data'


class FileTailer:
    """Reads only newly appended complete lines; handles rotation and truncation."""
    def __init__(self, path):
        self.path, self.offset, self.ident, self.parser = path, None, None, LineParser()

    def read_new(self):
        st = os.stat(self.path)
        ident = (st.st_ino, st.st_dev) if st.st_ino else None
        if self.offset is not None and (st.st_size < self.offset or (ident and self.ident and ident != self.ident)):
            self.offset, self.parser = None, LineParser()          # rotated or truncated: start again
        self.ident = ident
        first = self.offset is None
        with open(self.path, 'rb') as fh:
            if first:
                head = fh.read(4096).decode('utf-8', 'replace')
                for ln in head.splitlines():
                    if ln.lower().startswith('#fields:'):
                        self.parser.fields = ln[8:].split()
                start = max(0, st.st_size - BOOTSTRAP_BYTES)
                fh.seek(start)
                if start:
                    fh.readline()                                   # drop the partial first line
                self.offset = fh.tell()
            else:
                fh.seek(self.offset)
            chunk = fh.read(MAX_READ_BYTES)
        end = chunk.rfind(b'\n')
        if end < 0:
            return []
        self.offset += end + 1
        return [r for r in (self.parser.parse(ln) for ln in chunk[:end + 1].decode('utf-8', 'replace').splitlines()) if r]


def _allowed_name(path):
    n = os.path.basename(path).lower()
    return '.log' in n or n.endswith(('.txt', '.jsonl', '.ndjson'))


def expand_source(path):
    """Files a configured path refers to: a file, a folder (its newest *.log files) or a glob pattern."""
    path = os.path.expanduser(path)
    if os.path.isdir(path):
        found = (glob.glob(os.path.join(path, '*.log')) + glob.glob(os.path.join(path, '*.log.*')) +
                 glob.glob(os.path.join(path, '*.txt')) + glob.glob(os.path.join(path, '*.jsonl')) +
                 glob.glob(os.path.join(path, '*.ndjson')))
    elif any(c in path for c in '*?['):
        found = glob.glob(path)
    else:
        found = [path] if os.path.isfile(path) else []
    found = [f for f in found if os.path.isfile(f) and _allowed_name(f)]
    found.sort(key=lambda f: os.path.getmtime(f), reverse=True)
    return found[:MAX_FILES]


def validate_sources(raw):
    if not isinstance(raw, list) or len(raw) > MAX_SOURCES:
        raise ValueError(f'Give between 0 and {MAX_SOURCES} log sources.')
    out = []
    for item in raw:
        path = str((item or {}).get('path', '')).strip()
        label = str((item or {}).get('label', '')).strip()[:60]
        if not path or len(path) > 500 or '\x00' in path:
            raise ValueError('Each source needs a file, folder or pattern path.')
        if not any(c in path for c in '*?[') and os.path.isfile(os.path.expanduser(path)) and not _allowed_name(path):
            raise ValueError(f'{os.path.basename(path)}: only .log, .txt, .jsonl or .ndjson files can be read.')
        out.append({'path': path, 'label': label or os.path.basename(path.rstrip('/\\')) or path})
    return out


# ------------------------------------------------------------------ geolocation
class GeoResolver:
    """Looks up public IPs in a background thread so the live view never waits on the network."""
    def __init__(self, fn, sync=False, max_pending=400):
        self.fn, self.sync, self.cache = fn, sync, {}
        self.pending, self.q = set(), queue.Queue(maxsize=max_pending)
        self._lock = threading.Lock()
        self._thread = None

    def get(self, ip):
        try:
            if not ipaddress.ip_address(ip).is_global:
                return {'available': False, 'private': True}
        except ValueError:
            return {'available': False}
        with self._lock:
            if ip in self.cache:
                return self.cache[ip]
            if ip in self.pending:
                return None
            self.pending.add(ip)
        if self.sync:
            self._resolve(ip)
            return self.cache.get(ip)
        try:
            self.q.put_nowait(ip)
        except queue.Full:
            with self._lock:
                self.pending.discard(ip)
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name='webguard-attack-geo', daemon=True)
            self._thread.start()
        return None

    def peek(self, ip):
        with self._lock:
            return self.cache.get(ip)

    def _resolve(self, ip):
        try:
            g = self.fn(ip) or {}
        except Exception:
            g = {}
        ok = bool(g.get('available')) and g.get('latitude') is not None and g.get('longitude') is not None
        val = ({'available': True, 'lat': g['latitude'], 'lon': g['longitude'], 'country': g.get('country'),
                'country_code': g.get('country_code'), 'city': g.get('city')} if ok else {'available': False})
        with self._lock:
            self.cache[ip] = val
            self.pending.discard(ip)
            if len(self.cache) > 5000:
                self.cache.pop(next(iter(self.cache)))

    def _run(self):
        while True:
            self._resolve(self.q.get())
            time.sleep(0.4)             # stay gentle with the free lookup service


# ------------------------------------------------------------------ monitor
class AttackMonitor:
    def __init__(self, geo=None, clock=time.time, max_events=MAX_EVENTS):
        self.geo, self.clock = geo, clock
        self.sources, self.enabled = [], False
        self.tailers, self.status = {}, {}
        self.events, self.seq = deque(maxlen=max_events), 0
        self.requests_seen = 0
        self._windows, self._cooldown = {}, {}
        self._lock = threading.RLock()
        self._stop, self._thread = threading.Event(), None

    def configure(self, sources, enabled):
        with self._lock:
            self.sources, self.enabled = sources, bool(enabled)
            keep = {f for s in sources for f in expand_source(s['path'])}
            self.tailers = {k: v for k, v in self.tailers.items() if k in keep}

    def _ingest(self, rec, label):
        self.requests_seen += 1
        now = self.clock()
        types = list(classify(rec))
        ip, ts = rec['ip'], rec['ts']
        # aggregate rules use the log's own timestamps, so replayed history is judged on its own time
        if rec['method'] == 'POST' and LOGIN_PATH.search(rec['path'].split('?')[0]):
            if self._burst((ip, 'login'), ts, BRUTE_COUNT, BRUTE_WINDOW):
                types.append(('brute_force', 'high'))
        if rec['status'] == 404:
            if self._burst((ip, '404'), ts, SCAN_COUNT, SCAN_WINDOW):
                types.append(('directory_scan', 'medium'))
        if not types:
            return
        self.seq += 1
        sev = max((s for _, s in types), key=lambda s: SEV_RANK[s])
        self.events.append({'seq': self.seq, 'ts': ts, 'ip': ip, 'site': label, 'method': rec['method'], 'path': rec['path'][:200],
                            'status': rec['status'], 'types': [t for t, _ in types], 'severity': sev,
                            'ua': (rec.get('ua') or '')[:80], 'replay': now - ts > REPLAY_SECONDS})
        if self.geo:
            self.geo.get(ip)

    def _burst(self, key, ts, count, window):
        dq = self._windows.setdefault(key, deque())
        dq.append(ts)
        while dq and ts - dq[0] > window:
            dq.popleft()
        if len(dq) >= count and ts - self._cooldown.get(key, -10**12) > window:
            self._cooldown[key] = ts
            return True
        if len(self._windows) > 20000:
            self._windows.clear()
        return False

    def poll(self):
        with self._lock:
            if not self.enabled:
                return 0
            before, status = self.seq, {}
            for src in self.sources:
                files = expand_source(src['path'])
                st = {'label': src['label'], 'path': src['path'], 'files': len(files), 'error': None, 'formats': []}
                if not files:
                    st['error'] = 'No readable .log/.txt/.jsonl/.ndjson file found at this path.'
                for f in files:
                    try:
                        fmt = detect_log_format(f)
                        if fmt not in st['formats']:
                            st['formats'].append(fmt)
                        t = self.tailers.setdefault(f, FileTailer(f))
                        for rec in t.read_new():
                            self._ingest(rec, src['label'])
                    except OSError as exc:
                        st['error'] = f'{os.path.basename(f)}: {exc.strerror or exc}'
                status[src['path']] = st
            self.status = status
            return self.seq - before

    def start(self, interval=1.0):
        if self._thread and self._thread.is_alive():
            return

        def loop():
            while not self._stop.wait(interval):
                try:
                    self.poll()
                except Exception:
                    pass
        self._thread = threading.Thread(target=loop, name='webguard-attack-logs', daemon=True)
        self._thread.start()

    def recent_events(self):
        """A copy of the in-memory attack events (newest last), safe to read from other threads."""
        with self._lock:
            return list(self.events)

    def events_since(self, ts):
        """Copies of the (ip, ts, severity) of attack-like events at or after ts, for read-only counting (block list hits)."""
        with self._lock:
            return [{'ip': e['ip'], 'ts': e['ts'], 'severity': e['severity']} for e in self.events if e['ts'] >= ts]

    def snapshot(self, since=0, now=None, limit=200):
        with self._lock:
            now = self.clock() if now is None else now
            ev = list(self.events)
            new = [e for e in ev if e['seq'] > since][-limit:]
            hour = [e for e in ev if now - e['ts'] <= 3600]
            five = [e for e in hour if now - e['ts'] <= 300]
            by_type = Counter(t for e in hour for t in e['types'])
            by_ip = Counter(e['ip'] for e in hour)
            by_site = Counter(e['site'] for e in hour)
            sev_ip = {}
            for e in hour:
                cur = sev_ip.get(e['ip'])
                if cur is None or SEV_RANK[e['severity']] > SEV_RANK[cur]:
                    sev_ip[e['ip']] = e['severity']
            geo, countries = {}, Counter()
            wanted = {e['ip'] for e in new} | {ip for ip, _ in by_ip.most_common(10)} | {e['ip'] for e in five}
            for ip in set(by_ip) | wanted:
                g = (self.geo.get(ip) if ip in wanted else self.geo.peek(ip)) if self.geo else None
                if g and g.get('available'):
                    if ip in wanted:
                        geo[ip] = g
                    countries[g.get('country') or 'Unknown'] += by_ip[ip]
            top_ips = [{'ip': ip, 'count': n, 'severity': sev_ip.get(ip), 'country': (self.geo.peek(ip) or {}).get('country') if self.geo else None}
                       for ip, n in by_ip.most_common(10)]
            return {'enabled': self.enabled, 'seq': self.seq, 'events': new, 'geo': geo, 'last_5_min': len(five), 'last_hour': len(hour),
                    'unique_ips_hour': len(by_ip), 'requests_seen': self.requests_seen,
                    'by_type': [{'type': t, 'label': LABELS.get(t, t), 'count': n} for t, n in by_type.most_common()],
                    'top_ips': top_ips, 'top_countries': [{'country': c, 'count': n} for c, n in countries.most_common(8)],
                    'by_site': [{'site': s, 'count': n} for s, n in by_site.most_common()],
                    'sources': list(self.status.values()), 'now': int(now)}
