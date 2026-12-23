# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Live NemesIIS chart data (3.24): suspicious IIS requests per time bucket.

Incremental and bounded: each refresh reads only the bytes appended to each IIS log since the last refresh (at most
MAX_NEW_BYTES per file), and a new file is started from its newest INITIAL_BYTES. Only per-minute counts are kept
(requests, and suspicious requests by score), never the requests themselves, for KEEP_SECONDS of log time.
"""
import calendar
import os
import threading
import time
from collections import Counter

import nemesiis_detector as nd

INITIAL_BYTES = 20_000_000
MAX_NEW_BYTES = 5_000_000
KEEP_SECONDS = 26 * 3600
WINDOWS = {60: 60, 360: 300, 1440: 1200}        # window minutes -> bucket seconds (60, 72 and 72 buckets)


def _epoch(rec):
    try:
        return calendar.timegm(time.strptime(f"{rec.get('date')} {rec.get('time')}", '%Y-%m-%d %H:%M:%S'))
    except (TypeError, ValueError):
        return None


class Timeline:
    def __init__(self):
        self.lock = threading.Lock()
        self.files = {}          # path -> {'offset', 'fields'}
        self.minutes = {}        # epoch minute -> {'n': requests, 's': Counter(score -> suspicious count)}
        self.latest = None

    # ------------------------------------------------------------ reading
    def _read_new(self, path):
        st = self.files.get(path)
        try:
            size = os.path.getsize(path)
        except OSError:
            self.files.pop(path, None)
            return
        if st is None or size < st['offset']:                        # new or rotated/truncated file
            st = {'offset': 0, 'fields': nd.DEFAULT_FIELDS}
            if size > INITIAL_BYTES:
                with open(path, 'rb') as fh:
                    for ln in fh.read(65536).decode('utf-8', 'replace').splitlines():
                        if ln.startswith('#Fields:'):
                            st['fields'] = ln[len('#Fields:'):].split()
                st['offset'] = size - INITIAL_BYTES
                st['skip_partial'] = True
            self.files[path] = st
        if size == st['offset']:
            return
        with open(path, 'rb') as fh:
            fh.seek(st['offset'])
            chunk = fh.read(min(MAX_NEW_BYTES, size - st['offset']))
        if st.pop('skip_partial', False):
            cut = chunk.find(b'\n')
            st['offset'] += cut + 1 if cut >= 0 else len(chunk)
            chunk = chunk[cut + 1:] if cut >= 0 else b''
        end = chunk.rfind(b'\n')
        if end < 0:                     # no complete line yet
            if len(chunk) >= MAX_NEW_BYTES:
                st['offset'] += len(chunk)          # one absurd line: skip it
            return
        st['offset'] += end + 1
        for raw in chunk[:end].decode('utf-8', 'replace').splitlines():
            line = raw.rstrip('\r')
            if not line:
                continue
            if line.startswith('#'):
                if line.startswith('#Fields:'):
                    st['fields'] = line[len('#Fields:'):].split()
                continue
            parts = line.split(' ')
            if len(parts) != len(st['fields']):
                continue
            rec = dict(zip(st['fields'], parts))
            ts = _epoch(rec)
            if ts is None:
                continue
            m = self.minutes.setdefault(ts - ts % 60, {'n': 0, 's': Counter()})
            m['n'] += 1
            score = sum(h.weight for h in nd.evaluate(rec))
            if score:
                m['s'][score] += 1
            if self.latest is None or ts > self.latest:
                self.latest = ts

    def refresh(self, paths):
        with self.lock:
            paths = list(paths)
            for gone in set(self.files) - set(paths):
                self.files.pop(gone)
            for p in paths:
                self._read_new(p)
            if self.latest is not None:
                floor = self.latest - KEEP_SECONDS
                for k in [k for k in self.minutes if k < floor]:
                    del self.minutes[k]

    def reset(self):
        with self.lock:
            self.files.clear()
            self.minutes.clear()
            self.latest = None

    # ------------------------------------------------------------ chart data
    def buckets(self, minutes=60, threshold=3, now=None):
        step = WINDOWS.get(minutes, 60)
        minutes = minutes if minutes in WINDOWS else 60
        count = minutes * 60 // step
        now = int(now if now is not None else time.time())
        with self.lock:
            end = now - now % step + step
            live = True
            start = end - count * step
            if self.latest is not None and not any(start <= k < end for k in self.minutes):   # also covers a PC clock behind the server's
                end = self.latest - self.latest % step + step          # logs are not live: show their newest part
                start, live = end - count * step, False
            out = [{'t': start + i * step, 'requests': 0, 'total': 0, 'high': 0, 'medium': 0, 'low': 0} for i in range(count)]
            for k, m in self.minutes.items():
                if start <= k < end:
                    b = out[(k - start) // step]
                    b['requests'] += m['n']
                    for score, n in m['s'].items():
                        if score >= threshold:
                            b['total'] += n
                            b[nd.severity_for(score).lower()] += n
            latest = self.latest
        return {'buckets': out, 'bucket_seconds': step, 'minutes': minutes, 'live': live,
                'total': sum(b['total'] for b in out), 'high': sum(b['high'] for b in out),
                'requests': sum(b['requests'] for b in out), 'peak': max([b['total'] for b in out] + [0]),
                'latest_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(latest)) if latest else None}
