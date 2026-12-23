# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""WebGuard 6.2.0 - Live Motion Intelligence (LMI): a real-event bus for the live dashboard.

Nothing here is simulated. Events are created only when an existing WebGuard module reports a real
change (monitor incidents, access-log attack-like requests, scan completion, open-finding counts).
Events live in memory for this WebGuard session; the existing modules stay the system of record.
"""
import csv, io, json, threading, time
from collections import deque, Counter
from datetime import datetime, timezone

SEVERITIES = ('info', 'low', 'medium', 'high', 'critical')
RANK = {s: i for i, s in enumerate(SEVERITIES)}
STATUSES = ('open', 'acknowledged', 'resolved')
CATEGORIES = {
    'critical_threat': 'Critical Threat', 'security_alert': 'Security Alert',
    'website_monitoring': 'Website Monitoring', 'ssl_monitoring': 'SSL Monitoring',
    'threat_intelligence': 'Threat Intelligence', 'vulnerability': 'Vulnerability Scanner',
    'scan_activity': 'Scan Activity', 'system_monitoring': 'System Monitoring',
    'firewall': 'Firewall', 'system_update': 'System Update',
}
THREAT_CATEGORIES = ('critical_threat', 'security_alert', 'threat_intelligence', 'vulnerability')
RANGES = {'15m': (900, 60), '1h': (3600, 300), '24h': (86400, 3600), '7d': (604800, 21600), '30d': (2592000, 86400)}


def iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def norm_sev(value, default='info'):
    v = str(value or '').strip().lower()
    return v if v in RANK else default


class EventBus:
    """Thread-safe ring of events with unique IDs, duplicate grouping and acknowledge/resolve tracking."""

    def __init__(self, capacity=1000, window=600, clock=time.time):
        self.clock, self.window, self.capacity = clock, window, capacity
        self.lock = threading.RLock()
        self.events = {}            # event_id -> event
        self.order = deque()        # event_ids, oldest first
        self.by_key = {}            # dedupe key -> event_id (not resolved)
        self.log = deque(maxlen=2000)   # (seq, kind, event snapshot)
        self.occ = deque(maxlen=30000)  # (ts, severity, category) one per real occurrence
        self.resolved_ts = deque(maxlen=5000)
        self.seq = 0
        self.counter = 0
        self.started = clock()

    def _snap(self, e):
        return dict(e)

    def publish(self, event_type, severity, title, description, source, target='', category='security_alert', key=None, ts=None):
        """Returns (event, kind) with kind 'new' or 'repeat'. Repeats inside the window increase count, not noise."""
        severity, now = norm_sev(severity), (self.clock() if ts is None else min(float(ts), self.clock()))
        key = key or '%s|%s|%s' % (event_type, target, title)
        with self.lock:
            self.occ.append((now, severity, category))
            eid = self.by_key.get(key)
            e = self.events.get(eid) if eid else None
            if e and e['status'] != 'resolved' and now - e['last_ts'] <= self.window:
                e['count'] += 1
                e['last_ts'], e['last_seen'] = now, iso(now)
                if RANK[severity] > RANK[e['severity']]:
                    e['severity'] = severity
                e['description'] = description
                self.seq += 1
                self.log.append((self.seq, 'repeat', self._snap(e)))
                return e, 'repeat'
            self.counter += 1
            eid = 'WG-%s-%06d' % (datetime.fromtimestamp(now, timezone.utc).year, self.counter)
            e = {'event_id': eid, 'event_type': event_type, 'category': category, 'severity': severity,
                 'source': source, 'target': target, 'title': title, 'description': description,
                 'timestamp': iso(now), 'last_seen': iso(now), 'ts': now, 'last_ts': now,
                 'status': 'open', 'count': 1, 'key': key}
            self.events[eid] = e
            self.order.append(eid)
            self.by_key[key] = eid
            while len(self.order) > self.capacity:
                old = self.order.popleft()
                gone = self.events.pop(old, None)
                if gone and self.by_key.get(gone['key']) == old:
                    self.by_key.pop(gone['key'], None)
            self.seq += 1
            self.log.append((self.seq, 'new', self._snap(e)))
            return e, 'new'

    def set_status(self, event_id, status):
        if status not in STATUSES:
            raise ValueError('Unknown status')
        with self.lock:
            e = self.events.get(event_id)
            if not e:
                return None
            if e['status'] == status:
                return e
            e['status'] = status
            if status == 'resolved':
                self.resolved_ts.append(self.clock())
                if self.by_key.get(e['key']) == event_id:
                    self.by_key.pop(e['key'], None)
            self.seq += 1
            self.log.append((self.seq, 'status', self._snap(e)))
            return e

    def resolve_key(self, key):
        with self.lock:
            eid = self.by_key.get(key)
            return self.set_status(eid, 'resolved') if eid else None

    def changes_since(self, seq):
        with self.lock:
            return self.seq, [{'kind': k, 'event': ev} for s, k, ev in self.log if s > seq]

    def recent(self, limit=200, severity=None, status=None, category=None, query=None, since_ts=None):
        q = (query or '').strip().lower()
        with self.lock:
            out = []
            for eid in reversed(self.order):
                e = self.events[eid]
                if severity and e['severity'] != severity: continue
                if status and e['status'] != status: continue
                if category and e['category'] != category: continue
                if since_ts and e['last_ts'] < since_ts: continue
                if q and q not in (e['title'] + ' ' + e['description'] + ' ' + e['target'] + ' ' + e['event_id']).lower(): continue
                out.append(self._snap(e))
                if len(out) >= limit: break
            return out

    def timeline(self, range_key='1h'):
        span, step = RANGES.get(range_key, RANGES['1h'])
        now = self.clock()
        start = int((now - span) // step * step)
        n = int((now - start) // step) + 1
        buckets = [{'t': iso(start + i * step), 'info': 0, 'low': 0, 'medium': 0, 'high': 0, 'critical': 0} for i in range(n)]
        with self.lock:
            for ts, sev, cat in self.occ:
                i = int((ts - start) // step)
                if 0 <= i < n:
                    buckets[i][sev] += 1
        return {'range': range_key, 'bucket_seconds': step, 'buckets': buckets,
                'data_since': iso(self.started), 'note': 'Counts every real occurrence seen since this WebGuard session started.'}

    def stats(self):
        now = self.clock()
        with self.lock:
            live = [e for e in self.events.values() if e['status'] != 'resolved']
            threats = [e for e in live if e['category'] in THREAT_CATEGORIES and now - e['last_ts'] <= 86400 and e['severity'] != 'info']
            new_1h = sum(1 for ts, s, c in self.occ if now - ts <= 3600 and c in THREAT_CATEGORIES)
            prev_1h = sum(1 for ts, s, c in self.occ if 3600 < now - ts <= 7200 and c in THREAT_CATEGORIES)
            return {'active_threats': len(threats), 'unresolved': len(live),
                    'critical_open': sum(e['severity'] == 'critical' for e in live),
                    'by_severity': dict(Counter(e['severity'] for e in live)),
                    'new_1h': new_1h, 'prev_1h': prev_1h,
                    'resolved_24h': sum(1 for ts in self.resolved_ts if now - ts <= 86400),
                    'unacknowledged_critical': sum(e['severity'] == 'critical' and e['status'] == 'open' for e in live)}

    def export_csv(self, events):
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(['event_id', 'category', 'severity', 'detected_utc', 'last_seen_utc', 'count', 'source', 'target', 'status', 'title', 'description'])
        for e in events:
            w.writerow([_cell(x) for x in (e['event_id'], CATEGORIES.get(e['category'], e['category']), e['severity'], e['timestamp'],
                                           e['last_seen'], e['count'], e['source'], e['target'], e['status'], e['title'], e['description'])])
        return out.getvalue()


def _cell(v):
    s = str(v)
    return "'" + s if s[:1] in ('=', '+', '-', '@', '\t', '\r') else s


class Collector:
    """Turns real changes in WebGuard's modules into events. Sources are plain callables so tests can fake them."""

    def __init__(self, bus, sources, clock=time.time):
        self.bus, self.src, self.clock = bus, sources, clock
        self.lock = threading.RLock()
        self.mver = 0
        self.data = {'sites': [], 'scan': {}, 'markers': [], 'findings': {}, 'score': None, 'scans_completed': 0, 'blocked_ips': 0,
                     'sources': {}}
        self.series = {'score': deque(maxlen=2000), 'online': deque(maxlen=2000)}
        self._cursor, self._seen_inc, self._prev_scan_active = 0, set(), None
        self._prev_high, self._fail, self._markers = None, Counter(), {}
        self._last = {'queue': 0, 'grades': 0}
        self._thread = None

    def _call(self, name):
        fn = self.src.get(name)
        if not fn:
            return None
        try:
            v = fn()
            if self._fail[name] >= 2:
                self.bus.resolve_key('sys-' + name)
            self._fail[name] = 0
            self.data['sources'][name] = 'ok'
            return v
        except Exception as ex:
            self._fail[name] += 1
            self.data['sources'][name] = 'error'
            if self._fail[name] == 2:
                self.bus.publish('source_unavailable', 'medium', 'Data source not responding',
                                 'WebGuard could not read "%s" twice in a row (%s).' % (name, type(ex).__name__),
                                 'lmi_collector', name, 'system_monitoring', key='sys-' + name)
            return None

    def poll(self):
        now = self.clock()
        self._poll_monitor()
        self._poll_attacks(now)
        self._poll_scan()
        if now - self._last['queue'] >= 30:
            self._last['queue'] = now
            self._poll_findings()
        if now - self._last['grades'] >= 60:
            self._last['grades'] = now
            self._poll_grades(now)
        with self.lock:
            self.mver += 1

    def _poll_monitor(self):
        ov = self._call('monitor')
        if ov is None:
            return
        targets = ov.get('targets') or []
        sites = []
        for t in targets:
            sites.append({'id': t.get('id'), 'url': t.get('url'), 'state': t.get('state'), 'status': t.get('status'),
                          'latency_ms': t.get('latency_ms'), 'tls_days': t.get('tls_days'), 'uptime_24h': t.get('uptime_24h'),
                          'last_check': t.get('last_check_utc') or t.get('last_checked_utc'), 'active_incidents': t.get('active_incidents', 0)})
            days, key = t.get('tls_days'), 'ssl-%s' % t.get('id')
            if isinstance(days, (int, float)) and days <= 14:
                self.bus.publish('ssl_expiring', 'high' if days <= 7 else 'medium', 'SSL certificate expiring',
                                 '%s: %d day(s) remaining.' % (t.get('url'), days), 'certificate_check', t.get('url') or '', 'ssl_monitoring', key=key)
            elif isinstance(days, (int, float)):
                self.bus.resolve_key(key)
        open_ids = set()
        for a in ov.get('active_alerts') or []:
            open_ids.add(a['id'])
            if a['id'] in self._seen_inc:
                continue
            self._seen_inc.add(a['id'])
            k = str(a.get('key') or '')
            cat = 'website_monitoring' if k == 'down' else 'ssl_monitoring' if any(x in k for x in ('tls', 'ssl', 'cert')) else 'security_alert'
            sev = norm_sev(a.get('severity'), 'medium')
            self.bus.publish('monitor_incident', sev, a.get('title') or 'Monitor incident', (a.get('detail') or '') + ' ' + (a.get('url') or ''),
                             'website_monitor', a.get('url') or '', 'critical_threat' if sev == 'critical' else cat, key='mon-%s' % a['id'])
        for iid in list(self._seen_inc):
            if iid not in open_ids:
                self._seen_inc.discard(iid)
                ev = self.bus.resolve_key('mon-%s' % iid)
                if ev and ev['category'] == 'website_monitoring':
                    self.bus.publish('website_recovered', 'info', 'Website recovered', ev['target'] + ' is responding again.',
                                     'website_monitor', ev['target'], 'website_monitoring', key='rec-%s-%s' % (iid, int(self.clock())))
        online = sum(1 for s in sites if s['state'] in ('ok', 'alert'))
        with self.lock:
            self.data['sites'] = sites
            if sites:
                self.series['online'].append((self.clock(), round(100.0 * online / len(sites), 1)))

    def _poll_attacks(self, now):
        fn = self.src.get('attack')
        if not fn:
            return
        try:
            snap = fn(since=self._cursor)
            if snap.get('seq', 0) < self._cursor:
                self._cursor = 0
                snap = fn(since=0)
            self.data['sources']['attack'] = 'ok'
        except Exception:
            self.data['sources']['attack'] = 'error'
            return
        self._cursor = snap.get('seq', self._cursor)
        for e in snap.get('events') or []:
            types = sorted(e.get('types') or [])
            label = ', '.join(types) or 'attack-like request'
            self.bus.publish('suspicious_request', e.get('severity'), 'Attack-like request observed',
                             '%s on %s: %s. Observed in the access log; WebGuard has not blocked it.' % (e.get('ip'), e.get('site'), label),
                             'access_log', e.get('site') or '', 'security_alert', key='atk-%s-%s' % (e.get('ip'), '/'.join(types)), ts=e.get('ts'))
        for ip, g in (snap.get('geo') or {}).items():
            if g.get('available') and g.get('latitude') is not None and g.get('longitude') is not None:
                m = self._markers.setdefault(ip, {'ip': ip, 'count': 0})
                m.update(lat=g['latitude'], lon=g['longitude'], country=g.get('country'), city=g.get('city'), last_ts=now)
        sev = {}
        for e in snap.get('events') or []:
            m = self._markers.get(e.get('ip'))
            if m is not None:
                m['count'] += 1
                if RANK.get(e.get('severity'), 0) >= RANK.get(m.get('severity'), -1):
                    m['severity'] = norm_sev(e.get('severity'))
        for ip, m in self._markers.items():
            m.setdefault('severity', 'low')
        five, hour = snap.get('last_5_min', 0), snap.get('last_hour', 0)
        if hour >= 20 and five >= max(10, 3 * hour / 12.0):
            self.bus.publish('threat_spike', 'high', 'Unusual increase in attack-like requests',
                             '%d in the last 5 minutes against %d in the last hour (usual pace is about %d per 5 minutes).' % (five, hour, round(hour / 12.0)),
                             'lmi_collector', '', 'security_alert', key='spike')
        with self.lock:
            self.data['markers'] = sorted(self._markers.values(), key=lambda m: -m['last_ts'])[:100]

    def _poll_scan(self):
        s = self._call('scan')
        if s is None:
            return
        active = bool(s.get('active'))
        if self._prev_scan_active and not active:
            if s.get('error'):
                self.bus.publish('scan_failed', 'medium', 'Security scan failed', '%s: %s' % (s.get('base_url') or 'scan', s.get('error')),
                                 'website_scanner', s.get('base_url') or '', 'scan_activity', key='scan-%d' % int(self.clock()))
            else:
                self.bus.publish('scan_completed', 'info', 'Security scan completed',
                                 '%s: %s page(s), %s item(s) for review.' % (s.get('base_url'), s.get('pages_attempted'), s.get('security_findings')),
                                 'website_scanner', s.get('base_url') or '', 'scan_activity', key='scan-%d' % int(self.clock()))
            self._last['queue'] = 0
        self._prev_scan_active = active
        keep = ('active', 'phase', 'base_url', 'progress_percent', 'elapsed_seconds', 'security_findings', 'pages_attempted', 'pages_discovered', 'error')
        with self.lock:
            self.data['scan'] = {k: s.get(k) for k in keep}
            n = self._call('scans')
            if n is not None:
                self.data['scans_completed'] = n

    def _poll_findings(self):
        q = self._call('queue')
        b = self._call('blocked')
        with self.lock:
            if b is not None:
                self.data['blocked_ips'] = b
        if not q:
            return
        high = int(q.get('high', 0))
        if self._prev_high is not None and high > self._prev_high:
            self.bus.publish('findings_increased', 'high', 'Open high-priority items increased',
                             'High-priority open items rose from %d to %d.' % (self._prev_high, high), 'incident_queue', '', 'vulnerability',
                             key='findings-high-%d' % high)
        elif self._prev_high is not None and high < self._prev_high:
            self.bus.publish('findings_decreased', 'info', 'Open high-priority items decreased',
                             'High-priority open items fell from %d to %d (resolved or no longer observed).' % (self._prev_high, high),
                             'incident_queue', '', 'vulnerability', key='findings-low-%d-%d' % (high, int(self.clock())))
        self._prev_high = high
        with self.lock:
            self.data['findings'] = {'high': high, 'medium': int(q.get('medium', 0)), 'low': int(q.get('low', 0)), 'total': int(q.get('total', 0))}

    def _poll_grades(self, now):
        g = self._call('grades')
        if g is None:
            return
        scores = [x for x in g if isinstance(x, (int, float))]
        with self.lock:
            self.data['score'] = round(sum(scores) / len(scores)) if scores else None
            if scores:
                self.series['score'].append((now, self.data['score']))

    def metrics(self):
        st = self.bus.stats()
        with self.lock:
            d, sites = self.data, self.data['sites']
            f = d.get('findings') or {}
            sev = st['by_severity']
            return {
                'total_websites': len(sites), 'active_threats': st['active_threats'], 'new_1h': st['new_1h'], 'prev_1h': st['prev_1h'],
                'resolved_24h': st['resolved_24h'], 'unacknowledged_critical': st['unacknowledged_critical'],
                'vuln_critical': st['critical_open'], 'vuln_high': f.get('high', 0), 'vuln_medium': f.get('medium', 0), 'vuln_low': f.get('low', 0),
                'security_score': d['score'], 'scans_completed': d['scans_completed'], 'blocked_ips': d['blocked_ips'],
                'online_services': sum(1 for s in sites if s['state'] in ('ok', 'alert')), 'unresolved_events': st['unresolved'],
                'open_by_severity': sev}

    def payload(self):
        with self.lock:
            return {'metrics': self.metrics(), 'sites': list(self.data['sites']), 'scan': dict(self.data['scan']),
                    'markers': list(self.data['markers']), 'sources': dict(self.data['sources']),
                    'series': {k: [{'t': iso(t), 'v': v} for t, v in list(self.series[k])[-300:]] for k in self.series},
                    'server_time': iso(self.clock())}

    def start(self, interval=5.0):
        if self._thread and self._thread.is_alive():
            return

        def run():
            while True:
                try:
                    self.poll()
                except Exception:
                    pass
                time.sleep(interval)
        self._thread = threading.Thread(target=run, name='webguard-lmi', daemon=True)
        self._thread.start()


def register(app, bus, collector):
    from flask import Response, jsonify, request

    @app.get('/api/lmi/snapshot')
    def lmi_snapshot():
        out = collector.payload()
        out.update(seq=bus.seq, events=bus.recent(200), categories=CATEGORIES,
                   note='Every number and event comes from a real WebGuard module. Positions on the map are IP geolocation estimates, not confirmed locations.')
        return jsonify(out)

    @app.get('/api/lmi/events')
    def lmi_events():
        a = request.args
        since = time.time() - {'15m': 900, '1h': 3600, '24h': 86400, '7d': 604800, '30d': 2592000}.get(a.get('range', ''), 10 ** 9)
        ev = bus.recent(limit=min(int(a.get('limit', 500) or 500), 1000), severity=a.get('severity') or None, status=a.get('status') or None,
                        category=a.get('category') or None, query=a.get('q'), since_ts=since)
        if a.get('format') == 'csv':
            return Response(bus.export_csv(ev), mimetype='text/csv',
                            headers={'Content-Disposition': 'attachment; filename=webguard-notifications.csv'})
        return jsonify(events=ev)

    @app.get('/api/lmi/timeline')
    def lmi_timeline():
        return jsonify(bus.timeline(request.args.get('range', '1h')))

    @app.post('/api/lmi/events/<event_id>/status')
    def lmi_status(event_id):
        body = request.get_json(silent=True) or {}
        try:
            e = bus.set_status(event_id, str(body.get('status', '')))
        except ValueError:
            return jsonify(error='status must be open, acknowledged or resolved'), 400
        return (jsonify(event=e), 200) if e else (jsonify(error='Unknown event'), 404)

    @app.get('/api/lmi/stream')
    def lmi_stream():
        try:
            cur = max(0, int(request.headers.get('Last-Event-ID') or request.args.get('since', 0)))
        except (TypeError, ValueError):
            cur = 0

        def gen():
            nonlocal cur
            mv, beat = -1, time.monotonic()
            yield 'retry: 2000\n: WebGuard LMI stream connected\n\n'
            while True:
                if bus.seq < cur:
                    cur = 0
                seq, changes = bus.changes_since(cur)
                if changes:
                    cur = seq
                    yield 'id: %d\nevent: events\ndata: %s\n\n' % (seq, json.dumps({'seq': seq, 'changes': changes}, separators=(',', ':')))
                    beat = time.monotonic()
                if collector.mver != mv:
                    mv = collector.mver
                    yield 'event: metrics\ndata: %s\n\n' % json.dumps(collector.payload(), separators=(',', ':'))
                    beat = time.monotonic()
                elif time.monotonic() - beat >= 15:
                    yield ': keep-alive\n\n'
                    beat = time.monotonic()
                time.sleep(0.5)
        return Response(gen(), mimetype='text/event-stream',
                        headers={'Cache-Control': 'no-cache, no-transform', 'X-Accel-Buffering': 'no', 'Connection': 'keep-alive'})
