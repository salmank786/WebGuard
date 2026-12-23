# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""WebGuard: authorised, bounded, read-only website review."""
from flask import Flask, Response, request, jsonify, send_from_directory
from urllib.parse import urlsplit, urldefrag
import ipaddress, socket, time, sqlite3, json, uuid, ssl, sys, re, os
from pathlib import Path
from collections import deque
import threading
from bs4 import BeautifulSoup
from playwright.sync_api import sync_playwright
import requests
from xss import inspect_html
import research
import anomaly
from risk import classify_findings, overall_risk, risk_counts
import cert_intel
import cert_monitor as cert_monitor_mod
import monitor as monitor_mod
import threat_intel as threat_intel_mod
import intel_fusion as intel_fusion_mod
import ti_engine as ti_engine_mod
import osint_live as osint_live_mod
import threat_flow as threat_flow_mod
import blocklist as blocklist_mod
import csf_coverage as csf_mod
import header_fix as header_fix_mod
import threat_correlation as threat_correlation_mod
from scan_diff import diff_scans
import incident_queue as incident_queue_mod
import incident_workflow as incident_workflow_mod
import third_party as third_party_mod
import health_grade as health_grade_mod
import site_insights as insights_mod
import housekeeping as housekeeping_mod
import email_auth as email_auth_mod
import attack_logs as attack_logs_mod
import attack_insights as attack_insights_mod
import attack_heatmap as attack_heatmap_mod
import attack_pulse as attack_pulse_mod
import campaigns as campaigns_mod
import security_analyst as security_analyst_mod
import source_intel as source_intel_mod
import integration_core as integration_core_mod
import nemesiis_detector as nemesiis_mod
import nemesiis_exposure as nemesiis_exposure_mod
import nemesiis_timeline as nemesiis_timeline_mod
import sentinel_intelligence as sentinel_intel_mod
import digital_trust as digital_trust_mod
import integrity_monitor as integrity_mod
import security_controls as security_controls_mod
import types
from orphan_steps import (dynamic_url_detection, size_filter, simhash, similarity, orphan_score,
                          classify_with_follow, RESOURCE_EXTENSIONS as PAPER_EXTENSIONS)

app = Flask(__name__, static_folder='static')
MAX_BODY = 300_000
IA_START_YEAR = 1996      # the Internet Archive's first crawls; fixes the age scale of the orphan score
ORPHAN_CUTOFF = 0.9       # paper: keep pages with orphan score >= 0.9
HISTORY_DB = Path(__file__).with_name('webguard_history.sqlite3')
BACKUP_DIR = HISTORY_DB.with_name('backups')
LIVE_LOCK = threading.Lock()
SCHEDULER_LOCK = threading.Lock()
SCHEDULER_THREAD_STARTED = False
LIVE_STATS = {
    'active': False, 'phase': 'Idle', 'mode': None, 'base_url': None,
    'started_epoch': None, 'elapsed_seconds': 0, 'pages_discovered': 0,
    'pages_attempted': 0, 'pages_remaining': 0, 'active_requests': 0,
    'successful_responses': 0, 'failed_responses': 0, 'orphan_candidates': 0,
    'security_findings': 0, 'links_found': 0, 'requests_per_second': 0,
    'progress_percent': 0, 'last_updated': None, 'error': None
}

def update_live(**values):
    with LIVE_LOCK:
        LIVE_STATS.update(values)
        if LIVE_STATS.get('started_epoch'):
            elapsed = max(time.perf_counter() - LIVE_STATS['started_epoch'], 0.001)
            LIVE_STATS['elapsed_seconds'] = round(elapsed, 1)
            LIVE_STATS['requests_per_second'] = round(LIVE_STATS.get('pages_attempted', 0) / elapsed, 2)
        LIVE_STATS['last_updated'] = time.strftime('%H:%M:%S', time.localtime())

def begin_live_scan(mode, base):
    now = time.perf_counter()
    with LIVE_LOCK:
        if LIVE_STATS.get('active'):
            return False
        LIVE_STATS.update({
            'active': True, 'phase': 'Crawling website', 'mode': mode, 'base_url': base,
            'started_epoch': now, 'elapsed_seconds': 0, 'pages_discovered': 1,
            'pages_attempted': 0, 'pages_remaining': 1, 'active_requests': 0,
            'successful_responses': 0, 'failed_responses': 0, 'orphan_candidates': 0,
            'security_findings': 0, 'links_found': 0, 'requests_per_second': 0,
            'progress_percent': 0, 'error': None,
            'last_updated': time.strftime('%H:%M:%S', time.localtime())
        })
    return True

def live_snapshot():
    with LIVE_LOCK:
        data = dict(LIVE_STATS)
        if data.get('started_epoch'):
            elapsed = max(time.perf_counter() - data['started_epoch'], 0.001)
            data['elapsed_seconds'] = round(elapsed, 1)
            data['requests_per_second'] = round(data.get('pages_attempted', 0) / elapsed, 2)
        data.pop('started_epoch', None)
        return data

def init_history():
    with sqlite3.connect(HISTORY_DB) as db:
        db.execute('''CREATE TABLE IF NOT EXISTS scans (scan_id TEXT PRIMARY KEY, started_utc TEXT NOT NULL, base_url TEXT NOT NULL, mode TEXT NOT NULL, pages INTEGER NOT NULL, findings INTEGER NOT NULL, orphan_candidates INTEGER NOT NULL, duration_seconds REAL NOT NULL, result_json TEXT NOT NULL)''')
        db.execute('CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_utc DESC)')

def save_scan(result, mode, duration):
    with sqlite3.connect(HISTORY_DB) as db:
        db.execute('INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                   (uuid.uuid4().hex[:12], result['started_utc'], result['base_url'], mode,
                    result['summary']['pages'], result['summary']['findings_for_review'],
                    result['summary']['orphan_candidates'], round(duration, 3),
                    json.dumps(result, separators=(',', ':'))))


def init_scheduler():
    """Persist one opt-in recurring scan configuration on this computer."""
    with sqlite3.connect(HISTORY_DB) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS scheduler_config (
            id INTEGER PRIMARY KEY CHECK (id=1), enabled INTEGER NOT NULL DEFAULT 0,
            base_url TEXT NOT NULL DEFAULT '', mode TEXT NOT NULL DEFAULT 'advanced',
            max_pages INTEGER NOT NULL DEFAULT 50, delay REAL NOT NULL DEFAULT 1.5,
            interval_minutes INTEGER NOT NULL DEFAULT 15, next_run_epoch REAL,
            last_run_utc TEXT, last_status TEXT NOT NULL DEFAULT 'Not scheduled',
            last_error TEXT, updated_utc TEXT NOT NULL)""")
        db.execute("INSERT OR IGNORE INTO scheduler_config (id, updated_utc) VALUES (1, ?)",
                   (time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),))


def scheduler_snapshot():
    init_scheduler()
    with sqlite3.connect(HISTORY_DB) as db:
        db.row_factory = sqlite3.Row
        row = db.execute('SELECT * FROM scheduler_config WHERE id=1').fetchone()
    data = dict(row)
    next_epoch = data.pop('next_run_epoch')
    data['next_run_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(next_epoch)) if next_epoch else None
    data['enabled'] = bool(data['enabled'])
    return data


def scheduler_worker():
    """Run scheduled scans in the background; configuration survives app restarts."""
    while True:
        try:
            init_scheduler()
            now = time.time()
            with SCHEDULER_LOCK:
                with sqlite3.connect(HISTORY_DB, timeout=10) as db:
                    db.row_factory = sqlite3.Row
                    row = db.execute('SELECT * FROM scheduler_config WHERE id=1').fetchone()
                    if row and row['enabled'] and row['next_run_epoch'] and row['next_run_epoch'] <= now:
                        db.execute("UPDATE scheduler_config SET last_status='Running', last_error=NULL WHERE id=1")
                        config = dict(row)
                    else:
                        config = None
            if config:
                try:
                    # Dispatch through the same validated Flask route without a second HTTP listener.
                    with app.test_client() as client:
                        response = client.post('/api/crawl', json={
                            'url': config['base_url'], 'mode': config['mode'],
                            'max_pages': config['max_pages'], 'delay': config['delay'],
                            'authorized': True
                        })
                        payload = response.get_json(silent=True) or {}
                    status = 'Completed' if response.status_code == 200 else 'Failed'
                    err = None if response.status_code == 200 else str(payload.get('error', 'Scheduled scan failed'))[:500]
                except Exception as exc:
                    status, err = 'Failed', str(exc)[:500]
                finished = time.time()
                next_epoch = finished + int(config['interval_minutes']) * 60
                with sqlite3.connect(HISTORY_DB, timeout=10) as db:
                    db.execute("""UPDATE scheduler_config SET last_run_utc=?,
                        last_status=CASE WHEN enabled=1 THEN ? ELSE 'Stopped' END,
                        last_error=?, next_run_epoch=CASE WHEN enabled=1 THEN ? ELSE NULL END,
                        updated_utc=? WHERE id=1""",
                        (time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(finished)), status, err,
                         next_epoch, time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())))
            time.sleep(2)
        except Exception:
            time.sleep(5)


def start_scheduler_worker():
    global SCHEDULER_THREAD_STARTED
    with SCHEDULER_LOCK:
        if not SCHEDULER_THREAD_STARTED:
            thread = threading.Thread(target=scheduler_worker, name='webguard-scheduler', daemon=True)
            thread.start()
            SCHEDULER_THREAD_STARTED = True
# The paper's 68 resource extensions (Appendix B) plus .zip and .woff2.
RESOURCE_EXTENSIONS = tuple(sorted(set(PAPER_EXTENSIONS) | {'.zip', '.woff2'}))

def clean_url(url):
    url = urldefrag(str(url).strip())[0]
    p = urlsplit(url)
    if p.scheme not in ('http', 'https') or not p.hostname or p.username or p.password:
        raise ValueError('Use a valid HTTP(S) URL without embedded credentials.')
    return url

def public_host(url):
    host = urlsplit(clean_url(url)).hostname
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f'Host could not be resolved: {host}') from exc
    if not infos:
        raise ValueError('Host did not resolve to an IP address.')
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise ValueError('Private, loopback and reserved network targets are blocked.')

def same_origin(url, base):
    a, b = urlsplit(url), urlsplit(base)
    def port(p): return p.port or (443 if p.scheme == 'https' else 80)
    return (a.scheme, a.hostname, port(a)) == (b.scheme, b.hostname, port(b))

def archive_candidates(base, excluded, limit):
    """Return archived URLs whose last CDX snapshot predates this year.

    These are discovery leads only. A URL is labelled a potential orphan only
    after a bounded, same-origin live GET succeeds and the crawler did not find it.
    """
    if limit <= 0:
        return [], 'No attempt budget remained for archive discovery.'
    host = urlsplit(base).hostname
    try:
        response = requests.get(
            'https://web.archive.org/cdx/search/cdx',
            params={'url': host + '/*', 'output': 'json', 'filter': 'statuscode:200',
                    'fl': 'timestamp,original', 'limit': '5000'},
            timeout=15, headers={'User-Agent': 'WebGuard/1.0 (authorised passive research)'}
        )
        response.raise_for_status()
        rows = response.json()
        latest = {}
        for row in rows:
            if len(row) >= 2 and str(row[0]).isdigit():
                ts, original = str(row[0]), str(row[1])
                if original not in latest or ts > latest[original]:
                    latest[original] = ts
        year = time.gmtime().tm_year
        candidates = []
        for url, ts in latest.items():
            try:
                u = clean_url(url)
                if not same_origin(u, base) or u in excluded:
                    continue
                if urlsplit(u).path.lower().endswith(RESOURCE_EXTENSIONS):
                    continue
                if int(ts[:4]) < year:
                    candidates.append((u, ts))
            except (ValueError, TypeError):
                continue
        candidates.sort(key=lambda item: item[1])
        return candidates[:limit], None
    except Exception as exc:
        return [], f'Internet Archive discovery unavailable: {str(exc)[:180]}'

def fetch_snapshot(url, timestamp):
    """Last archived HTML of a URL (raw, via the id_ flag). Returns '' if unavailable."""
    try:
        r = requests.get(f'https://web.archive.org/web/{timestamp}id_/{url}', timeout=15, stream=True,
                         headers={'User-Agent': 'WebGuard/1.0 (authorised passive research)'})
        if r.status_code != 200:
            return ''
        body = b''
        for chunk in r.iter_content(8192):
            body += chunk
            if len(body) >= MAX_BODY:
                break
        return body.decode(r.encoding or 'utf-8', errors='replace')
    except Exception:
        return ''
    finally:
        time.sleep(1.0)


@app.get('/api/live-stats')
def live_stats():
    return jsonify(live_snapshot())


@app.get('/api/platform/overview')
def platform_overview():
    """One read-only operational view across WebGuard's independent feature modules."""
    try:
        monitor_data = MONITOR.overview()
    except Exception:
        monitor_data = {"targets": []}
    try:
        attack_data = ATTACK.snapshot(since=0)
    except Exception:
        attack_data = {"enabled": False, "last_hour": 0, "by_type": []}
    try:
        with sqlite3.connect(HISTORY_DB, timeout=10) as db:
            scan_count = db.execute('SELECT COUNT(*) FROM scans').fetchone()[0]
    except Exception:
        scan_count = 0
    incident_count = len(monitor_data.get('active_alerts', []))
    return jsonify(integration_core_mod.build_overview(
        monitor_data=monitor_data, attack_data=attack_data,
        scan_active=bool(live_snapshot().get('active')), scan_count=scan_count,
        incident_count=incident_count))

def init_integrity_db():
    with sqlite3.connect(HISTORY_DB, timeout=10) as db:
        db.execute("CREATE TABLE IF NOT EXISTS integrity_state (id INTEGER PRIMARY KEY CHECK(id=1), root TEXT NOT NULL, baseline_json TEXT NOT NULL, baseline_utc TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS integrity_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, scanned_utc TEXT NOT NULL, root TEXT NOT NULL, file_count INTEGER NOT NULL, changes_json TEXT NOT NULL, skipped INTEGER NOT NULL DEFAULT 0)")


@app.get('/api/integrity/status')
def integrity_status():
    init_integrity_db()
    with sqlite3.connect(HISTORY_DB, timeout=10) as db:
        state = db.execute('SELECT root, baseline_utc, baseline_json FROM integrity_state WHERE id=1').fetchone()
        runs = db.execute('SELECT id, scanned_utc, file_count, changes_json, skipped FROM integrity_runs ORDER BY id DESC LIMIT 20').fetchall()
    baseline = json.loads(state[2]) if state else {}
    recent = []
    for rid, scanned, count, changes_json, skipped in runs:
        changes = json.loads(changes_json)
        recent.append({'id': rid, 'scanned_utc': scanned, 'file_count': count, 'skipped': skipped, 'changes': changes})
    return jsonify({'configured': bool(state), 'root': state[0] if state else None,
                    'baseline_utc': state[1] if state else None, 'baseline_files': len(baseline.get('files', {})),
                    'recent_runs': recent, 'limits': {'max_files': integrity_mod.MAX_FILES, 'max_file_bytes': integrity_mod.MAX_FILE_BYTES}})


@app.post('/api/integrity/baseline')
def integrity_baseline():
    body = request.get_json(silent=True) or {}
    if body.get('confirmed') is not True:
        return jsonify(error='Confirm that you own or are authorised to monitor this local website directory.'), 400
    try:
        snap = integrity_mod.snapshot(body.get('path', ''))
        now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        init_integrity_db()
        with sqlite3.connect(HISTORY_DB, timeout=10) as db:
            db.execute('INSERT OR REPLACE INTO integrity_state (id, root, baseline_json, baseline_utc) VALUES (1, ?, ?, ?)',
                       (snap['root'], json.dumps(snap, separators=(',', ':')), now))
        return jsonify(ok=True, root=snap['root'], files=len(snap['files']), skipped=snap['skipped'], truncated=snap['truncated'], baseline_utc=now)
    except (ValueError, OSError) as exc:
        return jsonify(error=str(exc)), 400


@app.post('/api/integrity/scan')
def integrity_scan():
    init_integrity_db()
    with sqlite3.connect(HISTORY_DB, timeout=10) as db:
        state = db.execute('SELECT root, baseline_json FROM integrity_state WHERE id=1').fetchone()
    if not state:
        return jsonify(error='Create a trusted baseline before running a comparison.'), 409
    try:
        current = integrity_mod.snapshot(state[0])
        baseline = json.loads(state[1])
        changes = integrity_mod.compare(baseline, current)
        now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        with sqlite3.connect(HISTORY_DB, timeout=10) as db:
            db.execute('INSERT INTO integrity_runs (scanned_utc, root, file_count, changes_json, skipped) VALUES (?, ?, ?, ?, ?)',
                       (now, state[0], len(current['files']), json.dumps(changes, separators=(',', ':')), current['skipped']))
        return jsonify(ok=True, scanned_utc=now, root=state[0], file_count=len(current['files']), skipped=current['skipped'], truncated=current['truncated'], changes=changes,
                       summary={'total': len(changes), 'high': sum(c['risk']=='high' for c in changes), 'medium': sum(c['risk']=='medium' for c in changes), 'low': sum(c['risk']=='low' for c in changes)})
    except (ValueError, OSError) as exc:
        return jsonify(error=str(exc)), 400


@app.get('/')
def index():
    return send_from_directory(app.static_folder, 'index.html')

@app.post('/api/research/run')
def research_run():
    """Runs the research project's local evaluation (local test site only) for the dashboard."""
    try:
        return jsonify(research.run_evaluation())
    except Exception as exc:
        return jsonify(error=str(exc)), 409

@app.post('/api/crawl')
def crawl():
    body = request.get_json(force=True) or {}
    if body.get('authorized') is not True:
        return jsonify(error='Confirm you own the site or have explicit permission before crawling.'), 400
    started_clock = time.perf_counter()
    mode = str(body.get('mode', 'advanced')).lower()
    if mode not in ('fast', 'advanced'):
        return jsonify(error='Mode must be fast or advanced.'), 400
    try:
        base = clean_url(body.get('url', ''))
        public_host(base)
        requested_pages = int(body.get('max_pages', 100))
        max_pages = max(1, min(requested_pages, 100))
        requested_delay = float(body.get('delay', 1.5))
        delay = max(1.0, min(requested_delay, 5.0))
        if mode == 'fast':
            delay = 1.0
    except Exception as exc:
        return jsonify(error=str(exc)), 400

    # Reserve up to 20% of the unique-URL attempt budget for archived URL leads.
    archive_budget = min(20, max_pages // 4) if max_pages >= 4 else 0
    crawl_budget = max_pages - archive_budget
    queue = deque([base])
    attempted = set()  # every unique target page URL counts, including failures
    seen, edges, errors = {}, [], []
    archive_note = None
    if not begin_live_scan(mode, base):
        return jsonify(error='Another WebGuard scan is already running. Wait for it to finish.'), 409

    def guard_route(route):
        url = route.request.url
        try:
            # Check every navigation (including redirect destinations) and every
            # resource host before Chromium is allowed to request it.
            public_host(url)
            if route.request.is_navigation_request() and not same_origin(url, base):
                route.abort()
                return
            route.continue_()
        except Exception:
            route.abort()

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(ignore_https_errors=False, java_script_enabled=True)
            page = context.new_page()
            page.route('**/*', guard_route)
            while queue and len(attempted) < crawl_budget:
                url = queue.popleft()
                if url in attempted:
                    continue
                if not same_origin(url, base):
                    continue
                attempted.add(url)  # count before request, including failed attempts
                update_live(pages_attempted=len(attempted), pages_remaining=len(queue), active_requests=1,
                            progress_percent=min(99, round(len(attempted) / max(crawl_budget, 1) * 100)))
                try:
                    public_host(url)
                    resp = page.goto(url, wait_until='domcontentloaded', timeout=15000)
                    status_code = resp.status if resp else None
                    update_live(active_requests=0,
                                successful_responses=LIVE_STATS['successful_responses'] + (1 if status_code is not None and 200 <= status_code < 400 else 0),
                                failed_responses=LIVE_STATS['failed_responses'] + (1 if status_code is None or status_code >= 400 else 0))
                    if mode == 'advanced':
                        try:
                            page.wait_for_load_state('networkidle', timeout=1800)
                        except Exception:
                            pass
                    final = clean_url(page.url)
                    if not same_origin(final, base):
                        errors.append({'url': url, 'error': 'Navigation ended off-origin; page not followed'})
                        time.sleep(delay)
                        continue
                    # Re-resolve final URL after redirects as a second check.
                    public_host(final)
                    title = page.title()[:250]
                    html = page.content()[:MAX_BODY]
                    status = resp.status if resp else None
                    if status is not None and status >= 400:
                        errors.append({'url': url, 'error': f'HTTP {status}: page not available'})
                        time.sleep(delay)
                        continue
                    hdr = resp.all_headers() if resp else {}
                    links = []
                    for href in page.locator('a[href]').evaluate_all("els => els.map(a => a.href)"):
                        try:
                            u = clean_url(href)
                            if same_origin(u, base):
                                links.append(u)
                        except Exception:
                            pass
                    links = sorted(set(links))
                    seen[url] = {'url': url, 'final_url': final, 'title': title, 'status': status,
                                 'headers': hdr, 'links': links,
                                 'xss_indicators': inspect_html(url, html, hdr), 'html_bytes': len(html or ''),
                                 'external_refs': third_party_mod.extract_references(html, final, urlsplit(base).hostname)}
                    update_live(pages_discovered=len(seen) + len(queue), links_found=len(edges) + len(links),
                                pages_remaining=len(queue))
                    for link in links:
                        edges.append({'source': url, 'target': link})
                        if link not in attempted and link not in queue:
                            queue.append(link)
                except Exception as exc:
                    errors.append({'url': url, 'error': str(exc)[:240]})
                    update_live(active_requests=0, failed_responses=LIVE_STATS['failed_responses'] + 1)
                update_live(pages_attempted=len(attempted), pages_remaining=len(queue), pages_discovered=len(seen) + len(queue))
                time.sleep(delay)
            browser.close()
    except Exception as exc:
        update_live(active=False, phase='Failed', active_requests=0, error=str(exc)[:240])
        return jsonify(error=f'Browser crawler failed: {exc}. Install Chromium using the setup instructions.'), 500

    update_live(phase='Checking archived page candidates', active_requests=0, pages_attempted=len(attempted), pages_remaining=0)
    crawl_attempts = len(attempted)
    # A crawl is complete only if every discovered same-origin link was attempted.
    pending = [u for u in queue if u not in attempted]
    crawl_complete = not pending
    # Any URL that some crawled page links to is NOT an orphan, even if the budget stopped us from visiting it.
    linked_targets = {e['target'] for e in edges}
    excluded = set(seen) | attempted | linked_targets | set(pending)
    # Archive-assisted pipeline (Pletinckx, Borgolte and Fiebig, CCS 2021). Every request to the target
    # site counts toward the same attempt budget; unused crawl attempts roll over to these steps.
    year = time.gmtime().tm_year
    recent_year = year - 1                       # copyright year at or above this counts as "recent"
    max_age = max(1, year - IA_START_YEAR)
    budget = max_pages - len(attempted)
    archive_rows, archive_note = archive_candidates(base, excluded, 10**6 if budget > 0 else 0)
    if not crawl_complete and not archive_note:
        archive_note = 'Crawl stopped at the page limit, so archive leads may be linked from pages that were not crawled. Treat them as leads, not orphans.'
    funnel = {'archive_leads': len(archive_rows)}
    last_ts = dict(archive_rows)
    leads, dynamic_removed = dynamic_url_detection([u for u, _ in archive_rows], urlsplit(base).hostname)
    funnel['after_dynamic_url_detection'] = len(leads)

    session = requests.Session()
    session.trust_env = False
    session.headers.update({'User-Agent': 'WebGuard/1.0 (authorised passive research)'})

    def get_page(target):
        """One same-origin GET, no redirects followed, body capped. Counts toward the attempt budget."""
        if len(attempted) >= max_pages or not same_origin(target, base):
            return None, ''
        attempted.add(target)
        update_live(pages_attempted=len(attempted), active_requests=1,
                    progress_percent=min(99, round(len(attempted) / max_pages * 100)))
        try:
            public_host(target)
            with session.get(target, timeout=8, allow_redirects=False, stream=True) as response:
                body = b''
                for chunk in response.iter_content(8192):
                    body += chunk
                    if len(body) >= MAX_BODY:
                        break
                ctype = response.headers.get('Content-Type', '').lower()
                text = body.decode(response.encoding or 'utf-8', errors='replace')
                update_live(active_requests=0,
                            successful_responses=LIVE_STATS['successful_responses'] + (1 if 200 <= response.status_code < 400 else 0),
                            failed_responses=LIVE_STATS['failed_responses'] + (1 if response.status_code >= 400 else 0))
                if response.status_code == 200 and ctype and 'html' not in ctype:
                    return 0, ''                  # not an HTML page
                return response.status_code, text
        except Exception as exc:
            errors.append({'url': target, 'error': f'Archive candidate probe: {str(exc)[:180]}'})
            update_live(active_requests=0, failed_responses=LIVE_STATS['failed_responses'] + 1)
            return None, ''
        finally:
            update_live(pages_attempted=len(attempted), active_requests=0)
            time.sleep(delay)

    live = {}
    for candidate in leads:
        if len(attempted) >= max_pages:
            break
        if candidate in attempted:
            continue
        status, text = get_page(candidate)
        if status == 200:
            live[candidate] = text
    funnel['live_html_200'] = len(live)
    kept, size_removed = size_filter({u: len(t.encode('utf-8', 'ignore')) for u, t in live.items()})
    funnel['after_size_filter'] = len(kept)

    orphan_candidates, below_cutoff, discarded, recent_excluded = [], 0, 0, 0
    for candidate in kept:
        ts = last_ts[candidate]
        similarity_value, score, age = None, None, max(0, year - int(ts[:4]))
        snapshot = fetch_snapshot(candidate, ts)
        if snapshot:
            similarity_value = similarity(simhash(live[candidate]), simhash(snapshot))
            score = orphan_score(similarity_value, age, max_age=max_age)
            if score < ORPHAN_CUTOFF:
                below_cutoff += 1
                continue
        label = classify_with_follow(candidate, live[candidate], get_page,
                                     base_ok=lambda t: same_origin(t, base), recent_year=recent_year)
        if label['status'] == 'Discard':
            discarded += 1
            continue
        if label['status'] == 'Not orphaned':
            recent_excluded += 1
            continue
        evidence = ('URL appears in Internet Archive CDX history (last snapshot before this year), returned HTTP 200 and '
                    'no crawled page links to it.')
        if score is None:
            evidence += ' The archived snapshot could not be fetched, so the similarity score was not computed.'
        orphan_candidates.append({
            'url': candidate, 'last_archived': ts, 'live_status': 200,
            'age_years': age, 'similarity': None if similarity_value is None else round(similarity_value, 3),
            'orphan_score': None if score is None else round(score, 3),
            'page_type': label['type'], 'paper_label': label['status'],
            'evidence': evidence,
            'classification': ('Potential orphan candidate — manual verification required' if crawl_complete
                               else 'Archive lead — crawl incomplete, may be linked from pages not crawled; verify manually')})
    funnel['below_orphan_score_cutoff'] = below_cutoff
    funnel['error_pages_discarded'] = discarded
    funnel['recent_copyright_excluded'] = recent_excluded
    funnel['reported'] = len(orphan_candidates)
    orphan_candidates.sort(key=lambda o: (o['orphan_score'] is None, -(o['orphan_score'] or 0)))
    update_live(phase='Finalising analysis', orphan_candidates=len(orphan_candidates))

    inbound = {u: 0 for u in seen}
    for edge in edges:
        if edge['target'] in inbound:
            inbound[edge['target']] += 1
    anomaly_rows = []
    for url, item in seen.items():
        hh = {k.lower() for k, v in item['headers'].items() if v}
        anomaly_rows.append({'html_bytes': item.get('html_bytes', 0), 'link_count': len(item['links']),
                             'inbound_links': inbound[url], 'indicator_count': len(item['xss_indicators']),
                             'missing_headers': len({'content-security-policy', 'strict-transport-security',
                                                     'x-content-type-options', 'referrer-policy', 'permissions-policy'} - hh)})
    for item, result in zip(seen.values(), anomaly.score_pages(anomaly_rows)):
        item['anomaly'] = result
    headers_report = []
    for url, item in seen.items():
        item['inbound_links'] = inbound[url]
        # A crawl graph alone cannot establish orphan status.
        item['orphan_candidate'] = False
        h = {k.lower(): v for k, v in item['headers'].items()}
        item['security_headers'] = {name: bool(h.get(name)) for name in
            ['content-security-policy', 'strict-transport-security', 'x-content-type-options',
             'referrer-policy', 'permissions-policy']}
        headers_report.append({'url': url, 'status': item['status'], 'security_headers': item['security_headers']})

    findings = []
    for item in seen.values():
        for finding in item['xss_indicators']:
            # Deduplicate identical finding records from overlapping passive checks.
            findings.append({**finding, 'status': 'Potential indicator — manual verification required'})
        missing = [key for key, value in item['security_headers'].items() if not value]
        if missing:
            findings.append({'url': item['url'], 'type': 'Missing security-header hardening',
                'severity': 'Hardening', 'evidence': ', '.join(missing),
                'confidence': 'Configuration observation', 'status': 'Not a confirmed vulnerability'})
    unique_findings, finding_keys = [], set()
    for finding in findings:
        key = (finding.get('url'), finding.get('type'), finding.get('evidence'))
        if key not in finding_keys:
            finding_keys.add(key)
            unique_findings.append(finding)
    findings = classify_findings(unique_findings)
    risk = overall_risk(findings)
    result = dict(
        base_url=base, started_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        pages=list(seen.values()), edges=edges, errors=errors, findings=findings,
        orphan_candidates=orphan_candidates,
        third_party=third_party_mod.build_inventory(urlsplit(base).hostname, seen.values()),
        attempt_summary={'unique_page_urls_attempted': len(attempted), 'maximum': max_pages,
                         'successful_crawl_pages': len(seen),
                         'failed_or_unavailable_attempts': len([e for e in errors if e.get('url') in attempted]),
                         'archive_candidate_probes': len(attempted) - crawl_attempts},
        crawl_complete=crawl_complete, pipeline_funnel=funnel,
        archive_discovery={'source': 'Internet Archive CDX', 'note': archive_note,
                           'candidate_count': len(orphan_candidates)},
        risk={'overall': risk, 'counts': risk_counts(findings), 'alert': risk in ('High Risk', 'Moderate Risk')},
        summary={'pages': len(seen), 'edges': len(edges), 'orphan_candidates': len(orphan_candidates), 'crawl_complete': crawl_complete,
                 'findings_for_review': len(findings),
                 'anomalous_pages': sum(1 for i in seen.values() if i['anomaly']['flagged'])},
        scan_mode=mode, performance={'duration_seconds': round(time.perf_counter() - started_clock, 3),
                                     'pages_per_second': round(len(seen) / max(time.perf_counter() - started_clock, 0.001), 3),
                                     'delay_seconds': delay},
        limitations=('Indicators and header gaps are not confirmed SQL injection or XSS vulnerabilities. Orphan results are candidates only: Internet Archive coverage is incomplete and a live HTTP 200 page may still be intentionally hidden. '
                     'The 100 limit counts unique target page URLs attempted, including failures and archive probes; browser subresources are not counted as pages. '
                     'This is a passive review, not a full penetration test. Login-only routes and dynamic interactions may be missed.')
    )
    update_live(active=False, phase='Completed', active_requests=0, pages_remaining=0, progress_percent=100,
                pages_discovered=len(seen), pages_attempted=len(attempted), orphan_candidates=len(orphan_candidates),
                security_findings=len(findings), links_found=len(edges))
    try:
        init_history()
        save_scan(result, mode, time.perf_counter() - started_clock)
    except Exception as exc:
        result['history_warning'] = f'Scan completed, but history could not be saved: {str(exc)[:160]}'
    return jsonify(result)


@app.post('/api/certificate')
def certificate_intelligence():
    """Run a passive TLS certificate assessment against an authorised public HTTPS host."""
    body = request.get_json(silent=True) or {}
    if body.get('authorized') is not True:
        return jsonify(error='Confirm you own the website or have explicit permission before assessing its certificate.'), 400
    try:
        target = clean_url(body.get('url', ''))
        parts = urlsplit(target)
        if parts.scheme != 'https':
            raise ValueError('SSL/TLS certificate assessment requires an https:// URL.')
        public_host(target)
        port = parts.port or 443
        if not 1 <= port <= 65535:
            raise ValueError('Port must be between 1 and 65535.')
        report = cert_intel.analyze(parts.hostname, port)
        return jsonify(cert_intel.to_dict(report))
    except (ValueError, OSError, ssl.SSLError, TimeoutError) as exc:
        return jsonify(error=f'Certificate assessment failed: {str(exc)[:300]}'), 400
    except Exception as exc:
        app.logger.exception('Unexpected certificate assessment error')
        return jsonify(error=f'Certificate assessment failed: {str(exc)[:300]}'), 500

@app.get('/api/certificate-monitor')
def certificate_monitor_snapshot():
    cert_monitor_mod.start_worker()
    return jsonify(targets=cert_monitor_mod.snapshot(), alerts=cert_monitor_mod.alerts(), renewals=cert_monitor_mod.renewal_notices())

@app.get('/api/certificate-monitor/<int:target_id>/timeline')
def certificate_monitor_timeline(target_id):
    return jsonify(cert_monitor_mod.timeline(target_id))

@app.get('/api/certificate-monitor/<int:target_id>/compare')
def certificate_monitor_compare(target_id):
    return jsonify(cert_monitor_mod.compare(target_id))

@app.post('/api/certificate-monitor')
def certificate_monitor_add():
    body=request.get_json(silent=True) or {}
    if body.get('authorized') is not True:
        return jsonify(error='Confirm you own the website or have explicit permission before enabling recurring certificate monitoring.'),400
    try:
        raw=clean_url(body.get('url','')); parts=urlsplit(raw)
        if parts.scheme!='https': raise ValueError('Certificate monitoring requires https://.')
        public_host(raw)
        cert_monitor_mod.start_worker()
        url=cert_monitor_mod.add(raw,body.get('interval_minutes',1440))
        return jsonify(url=url,targets=cert_monitor_mod.snapshot(),alerts=cert_monitor_mod.alerts())
    except Exception as exc: return jsonify(error=f'Could not add certificate monitor: {str(exc)[:250]}'),400

@app.get('/api/certificate-monitor/<int:target_id>/history')
def certificate_monitor_history(target_id):
    return jsonify(history=cert_monitor_mod.history(target_id))

@app.delete('/api/certificate-monitor/<int:target_id>')
def certificate_monitor_delete(target_id):
    cert_monitor_mod.remove(target_id); return jsonify(ok=True)

@app.get('/api/certificate-monitor/report')
def certificate_monitor_report():
    from flask import Response
    rows=cert_monitor_mod.snapshot(); alerts=cert_monitor_mod.alerts()
    payload={'generated_at':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'targets':rows,'alerts':alerts,
             'notice':'Assessment evidence only. WebGuard does not renew certificates or guarantee future availability.'}
    return Response(json.dumps(payload,indent=2),mimetype='application/json',headers={'Content-Disposition':'attachment; filename=webguard-certificate-report.json'})

@app.get('/api/certificate-monitor/report.csv')
def certificate_monitor_report_csv():
    import csv, io
    rows=cert_monitor_mod.snapshot(); output=io.StringIO(); writer=csv.writer(output)
    writer.writerow(['URL','Issuer','Expires','Days remaining','TLS version','Cipher','Grade','Risk score','Last checked','Last error'])
    for x in rows: writer.writerow([x.get('url'),x.get('issuer'),x.get('not_after'),x.get('days_remaining'),x.get('tls_version'),x.get('cipher'),x.get('grade'),x.get('risk_score'),x.get('checked'),x.get('last_error')])
    return Response(output.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=webguard-certificate-report.csv'})

@app.get('/api/schedule')
def get_schedule():
    return jsonify(scheduler_snapshot())


@app.post('/api/schedule')
def set_schedule():
    body = request.get_json(force=True) or {}
    if body.get('authorized') is not True:
        return jsonify(error='Confirm you own the site or have explicit permission before scheduling scans.'), 400
    try:
        base = clean_url(body.get('url', ''))
        public_host(base)
        mode = str(body.get('mode', 'advanced')).lower()
        if mode not in ('fast', 'advanced'):
            raise ValueError('Mode must be fast or advanced.')
        interval = int(body.get('interval_minutes', 15))
        if interval not in (5, 15, 30, 60, 360, 1440):
            raise ValueError('Choose a supported interval: 5, 15, 30, 60, 360 or 1440 minutes.')
        max_pages = max(1, min(int(body.get('max_pages', 50)), 100))
        delay = max(1.0, min(float(body.get('delay', 1.5)), 5.0))
        if mode == 'fast':
            delay = 1.0
    except Exception as exc:
        return jsonify(error=str(exc)), 400
    next_epoch = time.time() + interval * 60
    now_utc = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    init_scheduler()
    with sqlite3.connect(HISTORY_DB) as db:
        db.execute("""UPDATE scheduler_config SET enabled=1, base_url=?, mode=?, max_pages=?, delay=?,
            interval_minutes=?, next_run_epoch=?, last_status='Scheduled', last_error=NULL, updated_utc=? WHERE id=1""",
            (base, mode, max_pages, delay, interval, next_epoch, now_utc))
    start_scheduler_worker()
    return jsonify(scheduler_snapshot()), 200


@app.post('/api/schedule/stop')
def stop_schedule():
    init_scheduler()
    with sqlite3.connect(HISTORY_DB) as db:
        db.execute("UPDATE scheduler_config SET enabled=0, next_run_epoch=NULL, last_status='Stopped', updated_utc=? WHERE id=1",
                   (time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),))
    return jsonify(scheduler_snapshot())


@app.get('/api/history')
def scan_history():
    init_history()
    with sqlite3.connect(HISTORY_DB) as db:
        db.row_factory = sqlite3.Row
        rows = db.execute('SELECT scan_id, started_utc, base_url, mode, pages, findings, orphan_candidates, duration_seconds FROM scans ORDER BY started_utc DESC LIMIT 25').fetchall()
    return jsonify(scans=[dict(row) for row in rows])

_INV_CASE_CACHE = {}       # case_id -> parsed case (saved cases never change, so this is safe)


def _investigation_domain_cases(limit=60):
    """Newest saved domain investigations (full case dicts, newest first), parsed once per case."""
    rows = [r for r in inv_store.list_cases(HISTORY_DB, limit) if r['kind'] == 'domain']
    wanted = [r['case_id'] for r in rows]
    for stale in [k for k in _INV_CASE_CACHE if k not in wanted]:
        _INV_CASE_CACHE.pop(stale, None)
    out = []
    for cid in wanted:
        if cid not in _INV_CASE_CACHE:
            case = inv_store.get_case(HISTORY_DB, cid)
            if case:
                _INV_CASE_CACHE[cid] = case
        if cid in _INV_CASE_CACHE:
            out.append(_INV_CASE_CACHE[cid])
    return out


def _queue_items():
    """Build the current ranked queue (read-only sources) with each item's workflow status applied."""
    init_history()
    monitor_open = MONITOR.incidents(status='open', limit=500)
    targets = MONITOR.overview().get('targets', [])
    correlations, scans = [], []
    with sqlite3.connect(HISTORY_DB) as db:
        db.row_factory = sqlite3.Row
        has = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='threat_correlations'").fetchone()
        if has:
            correlations = [dict(r) for r in db.execute("SELECT url, ip, first_seen_utc, last_seen_utc FROM threat_correlations WHERE status='open'")]
        latest = db.execute('SELECT s.result_json FROM scans s JOIN (SELECT base_url, MAX(started_utc) m FROM scans GROUP BY base_url) l '
                            'ON s.base_url=l.base_url AND s.started_utc=l.m').fetchall()
        for row in latest:
            try:
                scans.append(json.loads(row[0]))
            except ValueError:
                continue
        incident_workflow_mod.init(db)
        workflow = incident_workflow_mod.load(db)
    attack_items = []
    try:
        hosts = {incident_queue_mod.site_key(t.get('url', '')) for t in targets} | {incident_queue_mod.site_key(sc.get('base_url', '')) for sc in scans}
        events = ATTACK.recent_events()
        matches = attack_insights_mod.attacks_vs_scan(events, scans, hosts)
        attack_items = attack_insights_mod.queue_items(events, matches, hosts)
    except Exception:
        attack_items = []          # attack-log items are optional evidence: never let them break the queue
    investigation_items = []
    try:
        investigation_items = inv_queue_bridge.items_from_cases(_investigation_domain_cases())
    except Exception:
        investigation_items = []   # saved investigations are optional evidence: never let them break the queue
    items = incident_queue_mod.build_queue(monitor_open, targets, correlations, scans, attack_items=attack_items, investigation_items=investigation_items)
    return incident_workflow_mod.apply_status(items, workflow), workflow


@app.get('/api/incidents/queue')
def incident_queue():
    """Ranked queue (monitor incidents, stored threat matches, latest scan findings) plus workflow metrics."""
    items, workflow = _queue_items()
    active = [i for i in items if i['status'] in ('open', 'assigned')]
    metrics = incident_workflow_mod.metrics(items, workflow, MONITOR.incidents(limit=30))
    summary = incident_queue_mod.summarize(active)
    summary['hidden_resolved'] = len(items) - len(active)
    return jsonify(items=items, summary=summary, metrics=metrics,
                   generated_utc=time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime()),
                   note='Scores are triage priorities from observed evidence, not proof of compromise. '
                        'Threat matches shown here are the last stored correlation; run a correlation check to refresh them.')


@app.post('/api/incidents/status')
def incident_status():
    """Move one queue item through Open -> Assigned -> Resolved -> Closed (stored locally)."""
    if not request.is_json:
        return jsonify(error='Send JSON: {"key": "...", "status": "..."}'), 415
    body = request.get_json(silent=True) or {}
    key, status = str(body.get('key', '')), str(body.get('status', ''))
    if not key or len(key) > 400:
        return jsonify(error='A valid item key is required.'), 400
    items, workflow = _queue_items()
    match = next((i for i in items if i['key'] == key), None)
    if not match and key not in workflow:
        return jsonify(error='That item is not in the current queue.'), 404
    try:
        with sqlite3.connect(HISTORY_DB) as db:
            row = incident_workflow_mod.change_status(db, key, status, opened_utc=(match or {}).get('since'))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    _audit('queue_status', key, row['status'])
    return jsonify(ok=True, item_key=key, status=row['status'])


def _latest_scans(limit_each=1):
    """Latest `limit_each` saved scans per base_url, newest first: {base_url: [result dicts]}."""
    init_history()
    out = {}
    with sqlite3.connect(HISTORY_DB) as db:
        for (base,) in db.execute('SELECT DISTINCT base_url FROM scans').fetchall():
            rows = db.execute('SELECT result_json FROM scans WHERE base_url=? ORDER BY started_utc DESC LIMIT ?', (base, limit_each)).fetchall()
            parsed = []
            for r in rows:
                try:
                    parsed.append(json.loads(r[0]))
                except ValueError:
                    continue
            if parsed:
                out[base] = parsed
    return out


def _monitor_signals():
    """Per-hostname monitor facts from each target's last stored snapshot (read-only)."""
    signals = {}
    with sqlite3.connect(MONITOR.db_path) as db:
        for url, snap_json in db.execute('SELECT url, last_snapshot_json FROM monitor_targets'):
            try:
                snap = json.loads(snap_json) if snap_json else None
            except ValueError:
                snap = None
            host = incident_queue_mod.site_key(url)
            if not snap:
                signals[host] = {'up': None, 'tls_days': None, 'chain_trusted': None, 'missing_headers': None}
                continue
            tls = snap.get('tls') or {}
            up = bool(snap.get('up'))
            signals[host] = {'up': up, 'tls_days': tls.get('days_remaining'), 'chain_trusted': tls.get('chain_trusted'),
                             'tracked_headers': len(monitor_mod.TRACKED_HEADERS),
                             'missing_headers': (sum(1 for h in monitor_mod.TRACKED_HEADERS if h not in (snap.get('headers') or {})) if up else None),
                             'missing_header_names': ([h for h in monitor_mod.TRACKED_HEADERS if h not in (snap.get('headers') or {})] if up else [])}
    return signals


def _compute_grades(items=None):
    """Grade every known site (records an hourly history point). Returns (grades, queue items)."""
    if items is None:
        items, _ = _queue_items()
    active = [i for i in items if i['status'] in ('open', 'assigned')]
    scans = {incident_queue_mod.site_key(base): rows[0] for base, rows in _latest_scans(1).items()}
    signals = _monitor_signals()
    grades = []
    with sqlite3.connect(HISTORY_DB) as db:
        for site in sorted(set(scans) | set(signals)):
            g = health_grade_mod.grade_site(site, scans.get(site), signals.get(site), [i for i in active if i['site'] == site])
            g['trend'] = health_grade_mod.record_and_trend(db, site, g['score'])
            grades.append(g)
    grades.sort(key=lambda g: (g['score'] is None, g['score'] if g['score'] is not None else 0))
    return grades, items


@app.get('/api/health-grades')
def health_grades():
    """A-F grade per site from stored scans, monitor snapshots and active queue items. Records an hourly history point."""
    grades, _ = _compute_grades()
    return jsonify(sites=grades, note='A grade summarises observed hygiene (headers, certificate, availability, active items, external scripts). '
                                       'It is not a security guarantee. Trend compares with the last stored history point from over an hour ago.')


@app.get('/api/health-grades/history')
def health_grade_history():
    """Stored grade history per site (read-only; points are recorded hourly by /api/health-grades)."""
    try:
        days = max(1, min(365, int(request.args.get('days', 30))))
    except ValueError:
        return jsonify(error='days must be a whole number'), 400
    cutoff = time.time() - days * 86400
    with sqlite3.connect(HISTORY_DB) as db:
        db.execute(health_grade_mod.SCHEMA)
        rows = db.execute('SELECT site, ts_epoch, score FROM grade_history WHERE ts_epoch>=? ORDER BY site, ts_epoch', (cutoff,)).fetchall()
    sites = {}
    for site, ts, score in rows:
        sites.setdefault(site, []).append({'t': int(ts), 'score': score, 'grade': health_grade_mod.letter(score)})
    return jsonify(days=days, sites=[{'site': k, 'points': v} for k, v in sorted(sites.items())],
                   note='One point per site per hour while WebGuard is open. Gaps mean WebGuard was closed.')


def _target_hosts():
    return {t['id']: incident_queue_mod.site_key(t['url']) for t in MONITOR.overview().get('targets', [])}


@app.get('/api/site/<path:site>')
def site_detail(site):
    """Everything WebGuard knows about one site, assembled read-only from existing sources.

    No new scan, monitor check or network request is made by this endpoint; it only reads what
    monitors, scans, the incident queue and the live attack log already hold.
    """
    site = incident_queue_mod.site_key(site)
    targets = MONITOR.overview().get('targets', [])
    target = next((t for t in targets if incident_queue_mod.site_key(t['url']) == site), None)
    if target is not None:
        target = dict(target, tracked_header_count=len(monitor_mod.TRACKED_HEADERS))
    scans = {incident_queue_mod.site_key(base): rows[0] for base, rows in _latest_scans(1).items()}
    scan = scans.get(site)
    grades, items = _compute_grades()
    grade = next((g for g in grades if g['site'] == site), None)
    site_items = [i for i in items if i['site'] == site]
    if target is None and scan is None and not site_items:
        return jsonify(error=f'No monitor, scan or incident data is held for "{site}" yet.'), 404

    # attacker IPs observed against this site in the live attack log (read-only; no lookups triggered)
    try:
        events = [e for e in ATTACK.recent_events() if incident_queue_mod.site_key(e.get('site', '')) == site]
    except Exception:
        events = []
    by_ip = {}
    for e in events:
        rec = by_ip.setdefault(e['ip'], {'ip': e['ip'], 'count': 0, 'types': set(), 'last_ts': 0, 'severity': 'low'})
        rec['count'] += 1
        rec['types'] |= set(e.get('types') or [])
        rec['last_ts'] = max(rec['last_ts'], e.get('ts', 0))
        if SEV_RANK.get(e.get('severity', 'low'), 0) > SEV_RANK.get(rec['severity'], 0):
            rec['severity'] = e.get('severity', 'low')
    attackers = sorted(({**r, 'types': sorted(r['types']),
                          'last_seen_utc': time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(r['last_ts'])) if r['last_ts'] else None,
                          'block_snippets': _block_snippets(r['ip'])} for r in by_ip.values()),
                        key=lambda r: -r['count'])[:25]

    with sqlite3.connect(HISTORY_DB) as db:
        db.execute(health_grade_mod.SCHEMA)
        hist_rows = db.execute('SELECT ts_epoch, score FROM grade_history WHERE site=? AND ts_epoch>=? ORDER BY ts_epoch',
                               (site, time.time() - 30 * 86400)).fetchall()
    history = [{'t': int(ts), 'score': score, 'grade': health_grade_mod.letter(score)} for ts, score in hist_rows]

    return jsonify(site=site, target=target, scan_summary=(scan and {
        'base_url': scan.get('base_url'), 'pages': len(scan.get('pages') or []), 'findings': len(scan.get('findings') or []),
        'started_utc': scan.get('started_utc')}), grade=grade, history=history, incidents=site_items, attackers=attackers,
        note='Assembled from your existing monitors, scans, incident queue and live attack log. No new network request is made by this page.')


SEV_RANK = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'info': 0}


def _block_snippets(ip):
    """Copy-paste, read-only examples for blocking one IP on your own infrastructure. WebGuard never applies these."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {}
    return {
        'nginx': f'deny {ip};',
        'iptables': f'iptables -A INPUT -s {ip} -j DROP',
        'cloudflare': f'(ip.src eq {ip})  # Security > WAF > Create rule > Block',
        'ufw': f'ufw deny from {ip}',
    }



@app.get('/api/timeline')
def site_timeline():
    """Change timeline for one site (?site=<hostname>), or the list of known sites when omitted. Read-only."""
    hosts = _target_hosts()
    scans_by_site = {}
    for base, rows in _latest_scans(15).items():
        scans_by_site.setdefault(incident_queue_mod.site_key(base), []).extend(rows)
    known = sorted(set(hosts.values()) | set(scans_by_site))
    site = incident_queue_mod.site_key(request.args.get('site', '')) if request.args.get('site') else ''
    if not site:
        return jsonify(sites=known, events=[])
    if site not in known:
        return jsonify(error='No monitor or saved scan exists for that site.'), 404
    with sqlite3.connect(HISTORY_DB) as db:
        incident_workflow_mod.init(db)
        workflow = incident_workflow_mod.load(db)
    events = insights_mod.build_timeline(site, MONITOR.incidents(limit=500), hosts, scans_by_site.get(site, []), workflow)
    return jsonify(sites=known, site=site, events=events,
                   note='Entries are what WebGuard recorded (monitor checks, saved scans, your status changes). '
                        'Gaps mean nothing was checked, not that nothing changed.')


@app.get('/api/expiry-calendar')
def expiry_calendar():
    """Certificates expiring in the next 90 days, from each monitor's last stored TLS reading."""
    return jsonify(insights_mod.expiry_calendar(MONITOR.overview().get('targets', [])))


def _weekly_report_data():
    grades, items = _compute_grades()
    active = sorted([i for i in items if i['status'] in ('open', 'assigned')], key=lambda i: -i['score'])
    old_scores = {}
    cutoff = time.time() - 7 * 86400
    with sqlite3.connect(HISTORY_DB) as db:
        for g in grades:
            row = db.execute('SELECT score FROM grade_history WHERE site=? AND ts_epoch<=? ORDER BY ts_epoch DESC LIMIT 1', (g['site'], cutoff)).fetchone()
            if row:
                old_scores[g['site']] = row[0]
        incident_workflow_mod.init(db)
        workflow = incident_workflow_mod.load(db)
    started = [{'started_utc': r.get('started_utc')} for rows in _latest_scans(30).values() for r in rows]
    hosts = _target_hosts()
    expiry = insights_mod.expiry_calendar(MONITOR.overview().get('targets', []))
    return insights_mod.weekly_report(None, grades, old_scores, started, MONITOR.incidents(limit=500), hosts, active, workflow, expiry)


@app.get('/api/weekly-report')
def weekly_report_json():
    return jsonify(_weekly_report_data())


@app.get('/weekly-report')
def weekly_report_page():
    """One-page HTML summary generated on demand (open in a tab, print or save as PDF)."""
    return app.response_class(insights_mod.render_report_html(_weekly_report_data()), mimetype='text/html')


@app.get('/api/third-party')
def third_party_inventory():
    """External script/stylesheet inventory from the latest scan of each site, with changes since the previous scan."""
    sites = []
    for base, rows in _latest_scans(2).items():
        new = rows[0]
        old = rows[1] if len(rows) > 1 else None
        inv = new.get('third_party')
        sites.append({'base_url': base, 'started_utc': new.get('started_utc'), 'inventory': inv,
                      'diff': third_party_mod.diff_inventories(old.get('third_party') if old else None, inv),
                      'previous_scan_utc': old.get('started_utc') if old else None})
    sites.sort(key=lambda x: x['base_url'])
    return jsonify(sites=sites)


_INV_VERIFY_SLOTS = threading.BoundedSemaphore(2)


def _verify_investigation(item, key):
    """Re-run only the module behind an investigation finding (same authorisation as the original case) and record the outcome."""
    ref = item.get('ref') or {}
    if ref.get('module') not in inv_REGISTRY:
        return jsonify(error='That investigation module is no longer available.'), 400
    try:
        target = inv_parse_target(ref.get('target'))
    except inv_TargetError as exc:
        return jsonify(error=str(exc)), 400
    if not _INV_VERIFY_SLOTS.acquire(blocking=False):
        return jsonify(error='Two checks are already running. Try again shortly.'), 429
    try:
        case = inv_investigate(target, make_investigation_context(), {ref['module']}, authorized=bool(ref.get('authorized')))
    finally:
        _INV_VERIFY_SLOTS.release()
    inv_store.save_case(HISTORY_DB, case)        # saved so the queue reflects the fresh result
    result, detail = inv_queue_bridge.evaluate_rerun(case, ref['module'], ref['finding_title'])
    with sqlite3.connect(HISTORY_DB) as db:
        incident_workflow_mod.record_verification(db, key, result, opened_utc=item.get('since'))
    _audit('verify_fix', ref.get('target', ''), {'source': 'investigation', 'module': ref['module'], 'result': result})
    return jsonify(ok=True, result=result, detail=detail, checked_utc=case.get('finished_utc'), case_id=case.get('case_id'))


@app.post('/api/incidents/verify')
def incident_verify():
    """Re-run the monitor check behind a monitor-sourced item and record whether it is still reported."""
    if not request.is_json:
        return jsonify(error='Send JSON: {"key": "..."}'), 415
    key = str((request.get_json(silent=True) or {}).get('key', ''))
    items, _ = _queue_items()
    item = next((i for i in items if i['key'] == key), None)
    if not item:
        return jsonify(error='That item is not in the current queue.'), 404
    if item['source'] == 'investigation':
        return _verify_investigation(item, key)
    if item['source'] != 'monitor' or not item.get('ref') or not item['ref'].get('target_id'):
        return jsonify(error='Verify works for monitor and investigation items. For scan findings run a new scan; for threat-feed matches use Run correlation check.'), 400
    res = MONITOR.run_check(item['ref']['target_id'])
    if res is None:
        return jsonify(error='The monitor target no longer exists.'), 404
    snap, _conditions = res
    with sqlite3.connect(MONITOR.db_path) as mdb:
        inc = mdb.execute('SELECT status FROM monitor_incidents WHERE id=?', (item['ref']['id'],)).fetchone()
    if inc and inc[0] == 'resolved':
        result, detail = 'verified_fixed', 'The fresh check no longer reports this condition.'
    elif not snap.get('up') and item['ref'].get('key') != 'down':
        result, detail = 'inconclusive', 'The site did not respond, so this condition could not be re-checked.'
    else:
        result, detail = 'still_detected', 'The fresh check still reports this condition.'
    with sqlite3.connect(HISTORY_DB) as db:
        incident_workflow_mod.record_verification(db, key, result, opened_utc=item.get('since'))
    _audit('verify_fix', key, {'source': 'monitor', 'result': result})
    return jsonify(ok=True, result=result, detail=detail, checked_utc=snap.get('ts'))


@app.get('/api/history/compare')
def scan_history_compare():
    """Read-only comparison of two saved scans: ?old=<scan_id>&new=<scan_id>."""
    old_id, new_id = request.args.get('old', ''), request.args.get('new', '')
    if not old_id or not new_id:
        return jsonify(error='Choose two saved scans to compare.'), 400
    if old_id == new_id:
        return jsonify(error='Choose two different scans.'), 400
    init_history()
    with sqlite3.connect(HISTORY_DB) as db:
        rows = {r[0]: r[1] for r in db.execute('SELECT scan_id, result_json FROM scans WHERE scan_id IN (?, ?)', (old_id, new_id))}
    if old_id not in rows or new_id not in rows:
        return jsonify(error='One of the selected scans was not found.'), 404
    old, new = json.loads(rows[old_id]), json.loads(rows[new_id])
    if (old.get('started_utc') or '') > (new.get('started_utc') or ''):
        old, new = new, old   # always compare older to newer
    return jsonify(diff_scans(old, new))

@app.get('/api/history/<scan_id>')
def scan_history_detail(scan_id):
    init_history()
    with sqlite3.connect(HISTORY_DB) as db:
        row = db.execute('SELECT result_json FROM scans WHERE scan_id=?', (scan_id,)).fetchone()
    if not row:
        return jsonify(error='Scan not found.'), 404
    return app.response_class(row[0], mimetype='application/json')

# Global Threat Intelligence: independent, read-only public threat-feed visualisation.
THREAT_INTEL_CACHE = {"expires": 0, "payload": None}
THREAT_INTEL_LOCK = threading.Lock()
THREAT_RECORDS = {"key": None, "expires": 0, "records": [], "notes": []}   # raw records, shared by the overview and the flow map

INTEL_FUSION_CACHE = {"expires": 0, "payload": None}
INTEL_FUSION_LOCK = threading.Lock()

@app.get('/api/threat-intel/fusion')
def threat_intel_fusion():
    """Collect and cache public Feodo, URLhaus and CISA KEV intelligence."""
    now = time.time()
    with INTEL_FUSION_LOCK:
        cached = INTEL_FUSION_CACHE.get("payload")
        if cached and now < INTEL_FUSION_CACHE.get("expires", 0):
            return jsonify(cached)
        payload = intel_fusion_mod.collect()
        INTEL_FUSION_CACHE.update({"payload": payload, "expires": now + 300})
        if not payload.get("records"):
            return jsonify(payload), 503
        return jsonify(payload)


@app.get('/api/threat-intel/overview')
def threat_intel_overview():
    """Fetch and aggregate current public threat feeds; never scans monitored targets."""
    include_blocklist = request.args.get('blocklist', '0') == '1'
    cache_key = bool(include_blocklist)
    now = time.time()
    with THREAT_INTEL_LOCK:
        cached = THREAT_INTEL_CACHE.get('payload')
        if cached and THREAT_INTEL_CACHE.get('key') == cache_key and now < THREAT_INTEL_CACHE.get('expires', 0):
            return jsonify(cached)
        args = types.SimpleNamespace(no_blocklist_de=not include_blocklist, geolocate=100 if include_blocklist else 0)
        records, notes = threat_intel_mod.collect(args)
        if records:
            THREAT_RECORDS.update({"key": cache_key, "expires": now + 300, "records": records, "notes": notes})
        if not records:
            return jsonify({"error": "No threat-feed records were retrieved.", "notes": notes,
                            "sources": ["Feodo Tracker", "Blocklist.de (optional)"], "updated_utc": None}), 503
        figure = threat_intel_mod.build_figure(records, "WebGuard Global Threat Intelligence")
        counts = threat_intel_mod.aggregate(records)
        country_totals = {cc: sum(counter.values()) for cc, counter in counts.items()}
        payload = {
            "figure": json.loads(figure.to_json()),
            "total_indicators": len(records),
            "countries": len(country_totals),
            "sources": sorted({r.get('source', 'Unknown') for r in records}),
            "top_countries": sorted([{"country_code": cc, "indicators": n} for cc, n in country_totals.items()],
                                     key=lambda x: x['indicators'], reverse=True)[:10],
            "notes": notes,
            "updated_utc": time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime()),
            "refresh_seconds": 300,
            "blocklist_geolocation_enabled": include_blocklist
        }
        THREAT_INTEL_CACHE.update({"key": cache_key, "payload": payload, "expires": now + 300})
        return jsonify(payload)


@app.get('/api/threat-intel/flow')
def threat_intel_flow():
    """Animated-map data built from the same public feeds as the overview (shares its 5-minute cache; read-only)."""
    include_blocklist = request.args.get('blocklist', '0') == '1'
    now = time.time()
    with THREAT_INTEL_LOCK:
        if THREAT_RECORDS.get('records') and THREAT_RECORDS.get('key') == include_blocklist and now < THREAT_RECORDS.get('expires', 0):
            records, notes = THREAT_RECORDS['records'], THREAT_RECORDS['notes']
        else:
            args = types.SimpleNamespace(no_blocklist_de=not include_blocklist, geolocate=100 if include_blocklist else 0)
            records, notes = threat_intel_mod.collect(args)
            if records:
                THREAT_RECORDS.update({"key": include_blocklist, "expires": now + 300, "records": records, "notes": notes})
    if not records:
        return jsonify({"error": "No threat-feed records were retrieved.", "notes": notes, "updated_utc": None}), 503
    payload = threat_flow_mod.build(records)
    payload["notes"] = notes
    payload["refresh_seconds"] = 300
    return jsonify(payload)


# ---- Block list (3.18): a marking list only. Nothing here blocks traffic or touches a firewall or server. ----
def _blocklist_payload(db):
    rows = blocklist_mod.entries(db)
    ev = ATTACK.events_since(time.time() - 3600)
    per, total, sources = blocklist_mod.hits(rows, ev, 0)
    for r in rows:
        r['hits_1h'] = per.get(r['id'], 0)
        r['exportable'] = blocklist_mod.is_public(r)
    counts = {'total': len(rows), **{k: sum(1 for r in rows if r['kind'] == k) for k in ('ip', 'cidr', 'domain')}}
    return {'entries': rows, 'counts': counts, 'hits': {'requests_1h': total, 'sources_1h': sources},
            'formats': [{'key': k, 'label': v[0]} for k, v in blocklist_mod.FORMATS.items()],       # a list keeps our order (JSON objects get sorted)
            'note': 'Marking only: WebGuard does not block anything. Hits are attack-like requests in the last hour whose source IP is listed.'}


@app.get('/api/blocklist')
def blocklist_list():
    with sqlite3.connect(HISTORY_DB) as db:
        return jsonify(_blocklist_payload(db))


@app.post('/api/blocklist')
def blocklist_add():
    if not request.is_json:
        return jsonify(error='Send JSON: {"value": "...", "reason": "..."}'), 415
    body = request.get_json(silent=True) or {}
    try:
        with sqlite3.connect(HISTORY_DB) as db:
            entry, created = blocklist_mod.add(db, body.get('value'), body.get('reason', ''))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    if created:
        _audit('blocklist_add', entry['value'], entry['kind'])
    return jsonify(ok=True, created=created, entry=entry), (201 if created else 200)


@app.delete('/api/blocklist/<int:entry_id>')
def blocklist_remove(entry_id):
    with sqlite3.connect(HISTORY_DB) as db:
        gone = blocklist_mod.remove(db, entry_id)
    if not gone:
        return jsonify(error='That entry is not on the list.'), 404
    _audit('blocklist_remove', str(entry_id))
    return jsonify(ok=True)


@app.get('/api/blocklist/export')
def blocklist_export():
    """Download the list as text to review and apply yourself. Public IPs/networks only; WebGuard never applies it."""
    with sqlite3.connect(HISTORY_DB) as db:
        rows = blocklist_mod.entries(db)
    try:
        name, text, skipped = blocklist_mod.export(rows, request.args.get('format', 'txt'))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    _audit('blocklist_export', name, f'{len(rows)} entries, {skipped} skipped')
    resp = Response(text, mimetype='text/csv' if name.endswith('.csv') else 'text/plain')
    resp.headers['Content-Disposition'] = f'attachment; filename="{name}"'
    resp.headers['X-WebGuard-Skipped'] = str(skipped)
    resp.headers['Cache-Control'] = 'no-store'
    return resp



# ---- NemesIIS (CVE-2026-142748) detection (3.19): read-only checks of your own IIS logs and this host ------------
# Log files come only from the sources already saved under Live Attacks (never from a path in the request), only files
# whose content is IIS W3C are read, and each file is limited to its newest NEMESIIS_MAX_BYTES. Nothing is changed.
NEMESIIS_MAX_BYTES = 50_000_000
NEMESIIS_MAX_ALERTS = 200
NEMESIIS_LOCK = threading.Lock()
NEMESIIS_LAST = {}            # last log scan, kept in memory for the report download
KB_RE = re.compile(r'^KB\d{6,8}$')


def _nemesiis_files():
    files, skipped = [], []
    for src in load_attack_config().get('sources', []):
        for path in attack_logs_mod.expand_source(src.get('path', '')):
            fmt = attack_logs_mod.detect_log_format(path)
            (files if fmt == 'IIS W3C' else skipped).append({'source': src.get('label', ''), 'file': Path(path).name, 'path': path, 'format': fmt})
    return files, skipped


def _nemesiis_threshold():
    try:
        return min(10, max(1, int(request.args.get('threshold', 3))))
    except ValueError:
        return 3


@app.get('/api/nemesiis/logs')
def nemesiis_logs():
    """Run the NemesIIS heuristics over the configured IIS W3C logs. A hit is suspicious input, not proof of exploitation."""
    threshold = _nemesiis_threshold()
    files, skipped = _nemesiis_files()
    note = ('Heuristic matches show suspicious requests, not confirmed exploitation. Corroborate with the host checks, '
            'new files in web roots and Windows event logs. The fix is Microsoft\'s .NET Framework security update.')
    if not files:
        return jsonify(ran=False, files=[], skipped=skipped, alerts=[], stats={'rows': 0, 'malformed': 0, 'files': 0},
                       counts={'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}, threshold=threshold, note=note,
                       message='No IIS W3C log is configured. Add your IIS log folder under Live Attacks first.')
    if not NEMESIIS_LOCK.acquire(blocking=False):
        return jsonify(error='A NemesIIS log check is already running. Try again shortly.'), 429
    try:
        alerts, stats = nemesiis_mod.analyse([f['path'] for f in files], threshold, NEMESIIS_MAX_BYTES)
    finally:
        NEMESIIS_LOCK.release()
    counts = {k: sum(1 for a in alerts if a.severity == k) for k in ('HIGH', 'MEDIUM', 'LOW')}
    rows = sorted((nemesiis_mod.asdict(a) for a in alerts), key=lambda a: (-a['score'], a['timestamp']))
    for r in rows:
        r['source_file'] = Path(r['source_file']).name
    NEMESIIS_LAST.clear()
    NEMESIIS_LAST.update(alerts=alerts, stats=stats, when=time.time())
    _audit('nemesiis_log_check', f'{len(files)} IIS log file(s)', {'rows': stats['rows'], 'alerts': len(alerts), 'high': counts['HIGH'], 'threshold': threshold})
    return jsonify(ran=True, files=[{k: f[k] for k in ('source', 'file', 'format')} for f in files],
                   skipped=[{k: f[k] for k in ('source', 'file', 'format')} for f in skipped],
                   alerts=rows[:NEMESIIS_MAX_ALERTS], truncated=len(rows) > NEMESIIS_MAX_ALERTS, stats=stats, counts=counts,
                   threshold=threshold, max_mb_per_file=NEMESIIS_MAX_BYTES // 1_000_000, note=note)



# ---- NIST CSF 2.0 coverage (3.22): a description of WebGuard's own features, not an assessment of your organisation ----
@app.get('/api/csf-coverage')
def csf_coverage():
    data = csf_mod.build()
    if request.args.get('format') == 'md':
        resp = Response(csf_mod.markdown(data), mimetype='text/markdown')
        resp.headers['Content-Disposition'] = 'attachment; filename="webguard-nist-csf-coverage.md"'
        return resp
    return jsonify(data)


# ---- Security header fix generator (3.22): writes settings for YOU to apply; nothing is sent to or changed on any server ----
def _saved_scans():
    out = []
    with sqlite3.connect(HISTORY_DB) as db:
        for (raw,) in db.execute('SELECT s.result_json FROM scans s JOIN (SELECT base_url, MAX(started_utc) m FROM scans GROUP BY base_url) l '
                                 'ON s.base_url=l.base_url AND s.started_utc=l.m'):
            try:
                sc = json.loads(raw)
            except ValueError:
                continue
            if sc.get('base_url'):
                out.append(sc)
    return out


@app.get('/api/header-fix/sites')
def header_fix_sites():
    rows = []
    for sc in _saved_scans():
        counts, pages = header_fix_mod.missing_from_scan(sc)
        server = None
        for p in sc.get('pages') or []:
            server = server or header_fix_mod.guess_server(p.get('headers'))
        rows.append({'site': sc['base_url'], 'scanned_utc': sc.get('started_utc', ''), 'pages': pages, 'https': str(sc['base_url']).lower().startswith('https://'),
                     'missing': {k: counts.get(k, 0) for k in header_fix_mod.ORDER if counts.get(k)}, 'server_guess': server})
    rows.sort(key=lambda r: (-len(r['missing']), r['site']))
    return jsonify(sites=rows, servers=[{'key': k, 'label': v[0]} for k, v in header_fix_mod.SERVERS.items()],       # a list keeps our order
                   note='Built from headers WebGuard already saved from your latest scans. No requests are sent.')


@app.get('/api/header-fix')
def header_fix():
    site, server = request.args.get('site', ''), request.args.get('server', '')
    scan = next((sc for sc in _saved_scans() if sc['base_url'] == site), None)      # only a site WebGuard has really scanned
    if scan is None:
        return jsonify(error='That site has no saved scan. Scan it first.'), 404
    counts, pages = header_fix_mod.missing_from_scan(scan)
    try:
        out = header_fix_mod.render(site, server, set(counts), https=site.lower().startswith('https://'))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    out.update(site=site, pages=pages, missing={k: counts[k] for k in header_fix_mod.ORDER if k in counts})
    if request.args.get('download') == '1':
        _audit('header_fix_download', site, server)
        resp = Response(out['text'], mimetype='text/plain')
        resp.headers['Content-Disposition'] = f'attachment; filename="{out["filename"]}"'
        resp.headers['Cache-Control'] = 'no-store'
        return resp
    return jsonify(out)


@app.get('/api/nemesiis/exposure')
def nemesiis_exposure():
    """Which of your sites look like IIS / ASP.NET, from headers already saved by scans and monitors. Sends no requests."""
    scans, snaps = [], []
    with sqlite3.connect(HISTORY_DB) as db:
        for (raw,) in db.execute('SELECT s.result_json FROM scans s JOIN (SELECT base_url, MAX(started_utc) m FROM scans GROUP BY base_url) l '
                                 'ON s.base_url=l.base_url AND s.started_utc=l.m'):
            try:
                sc = json.loads(raw)
            except ValueError:
                continue
            scans.append({'base_url': sc.get('base_url', ''), 'started_utc': sc.get('started_utc', ''),
                          'pages': [{'url': p.get('url'), 'final_url': p.get('final_url'), 'headers': p.get('headers')} for p in (sc.get('pages') or [])[:50]]})
    try:
        with sqlite3.connect(MONITOR.db_path) as db:
            for url, raw in db.execute('SELECT url, last_snapshot_json FROM monitor_targets'):
                try:
                    snaps.append((url, json.loads(raw) if raw else None))
                except ValueError:
                    snaps.append((url, None))
    except sqlite3.Error:
        pass
    rows = nemesiis_exposure_mod.assess(scans, snaps)
    counts = {k: sum(1 for r in rows if r['verdict'] == k) for k in nemesiis_exposure_mod.VERDICTS}
    return jsonify(sites=rows, counts=counts, total=len(rows),
                   note='Based only on response headers WebGuard already saved. Headers can be removed or hidden by a CDN, '
                        'so "Not IIS" is a hint, not proof. Patching is the fix for any IIS server running .NET Framework.')


NEMESIIS_TIMELINE = nemesiis_timeline_mod.Timeline()


@app.get('/api/nemesiis/pulse')
def nemesiis_pulse():
    """Live chart data: suspicious IIS requests per time bucket. Reads only newly appended log bytes on each call."""
    try:
        minutes = int(request.args.get('minutes', 60))
    except ValueError:
        minutes = 60
    files, _ = _nemesiis_files()
    if not files:
        NEMESIIS_TIMELINE.reset()
        return jsonify(enabled=False, buckets=[], message='No IIS W3C log is configured. Add your IIS log folder under Live Attacks first.')
    NEMESIIS_TIMELINE.refresh([f['path'] for f in files])
    return jsonify(enabled=True, threshold=_nemesiis_threshold(), files=len(files),
                   **NEMESIIS_TIMELINE.buckets(minutes, _nemesiis_threshold()))

@app.get('/api/nemesiis/report')
def nemesiis_report():
    if not NEMESIIS_LAST:
        return jsonify(error='Run the log check first.'), 404
    text = nemesiis_mod.report_text(NEMESIIS_LAST['alerts'], NEMESIIS_LAST['stats'])
    _audit('nemesiis_report', 'nemesiis_report.md')
    resp = Response(text, mimetype='text/markdown')
    resp.headers['Content-Disposition'] = 'attachment; filename="nemesiis_report.md"'
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.get('/api/nemesiis/host')
def nemesiis_host():
    """Checks THIS computer only: w3wp.exe child processes (needs psutil) and, on Windows, the hotfix IDs you give."""
    kbs = [k.strip().upper() for k in request.args.get('kb', '').replace(';', ',').split(',') if k.strip()][:10]
    bad = [k for k in kbs if not KB_RE.match(k)]
    if bad:
        return jsonify(error=f'Not a KB number: {bad[0][:20]}. Use the form KB5012345.'), 400
    procs = nemesiis_mod.scan_w3wp_children()
    patch = nemesiis_mod.patch_status(kbs) if kbs else {'status': 'NOT_CHECKED', 'detail': 'Enter the KB number(s) for this OS and .NET version to check.'}
    platform_name = sys.platform
    _audit('nemesiis_host_check', platform_name, {'kbs': kbs, 'patch': patch.get('status'),
           'process_findings': None if procs is None else len(procs)})
    return jsonify(platform=platform_name, processes=procs, psutil_missing=procs is None,
                   process_high=sum(1 for p in (procs or []) if p['severity'] == 'HIGH'), patch=patch,
                   note='These checks look only at the computer running WebGuard. Run WebGuard on the IIS server itself for them to apply.')


# ---- Dashboard overview: site comparison and "since your last visit" ------------------------------------------
def _comparison_rows():
    grades, items = _compute_grades()
    targets = {incident_queue_mod.site_key(t['url']): t for t in MONITOR.overview().get('targets', [])}
    active = [i for i in items if i['status'] in ('open', 'assigned')]
    rows = []
    for g in grades:
        t = targets.get(g['site'])
        mine = [i for i in active if i['site'] == g['site']]
        rows.append({'site': g['site'], 'grade': g['grade'], 'score': g['score'],
                     'state': (t or {}).get('state') or 'no monitor',
                     'latency_ms': None if not t or t.get('latency_ms') is None else round(t['latency_ms']),
                     'tls_days': (t or {}).get('tls_days'), 'open_items': len(mine),
                     'high_items': sum(1 for i in mine if i.get('severity') == 'High'),
                     'missing_headers': len(t['missing_headers']) if t else None,
                     'top_fix': (g.get('fix_first') or [{}])[0].get('action')})
    # worst first: down sites, then lowest score; sites with no grade yet go last
    rows.sort(key=lambda r: (r['state'] != 'down', r['score'] is None, r['score'] if r['score'] is not None else 0, r['site']))
    return rows


@app.get('/api/site-comparison')
def site_comparison():
    return jsonify(sites=_comparison_rows())


@app.get('/api/changes')
def changes_since_visit():
    """What changed after ?since=<UTC time> across all sites (timeline events and grade-letter changes)."""
    since = incident_workflow_mod.parse_time(request.args.get('since', ''))
    if since is None:
        return jsonify(error='since must be a UTC time such as 2026-11-28T09:00:00Z'), 400
    hosts = _target_hosts()
    scans_by_site = {}
    for base, rows in _latest_scans(15).items():
        scans_by_site.setdefault(incident_queue_mod.site_key(base), []).extend(rows)
    known = sorted(set(hosts.values()) | set(scans_by_site))
    incidents = MONITOR.incidents(limit=500)
    with sqlite3.connect(HISTORY_DB) as db:
        incident_workflow_mod.init(db)
        workflow = incident_workflow_mod.load(db)
        cutoff = since.timestamp()
        before = {s: r[0] for s in known for r in [db.execute('SELECT score FROM grade_history WHERE site=? AND ts_epoch<=? ORDER BY ts_epoch DESC LIMIT 1', (s, cutoff)).fetchone()] if r}
    events = []
    for site in known:
        for e in insights_mod.build_timeline(site, incidents, hosts, scans_by_site.get(site, []), workflow):
            e['site'] = site
            events.append(e)
    now_scores = {r['site']: r['score'] for r in _comparison_rows() if r['score'] is not None}
    grade_changes = []
    for site, old in before.items():
        new = now_scores.get(site)
        if new is not None and health_grade_mod.letter(old) != health_grade_mod.letter(new):
            grade_changes.append({'site': site, 'before': health_grade_mod.letter(old), 'after': health_grade_mod.letter(new)})
    return jsonify(insights_mod.changes_since(events, grade_changes, since))


# ---- Live attack view from your own web-server access logs (see attack_logs.py) -------------------------------
ATTACK = attack_logs_mod.AttackMonitor(geo=attack_logs_mod.GeoResolver(monitor_mod.geolocate_public_ip))
ATTACK_SCHEMA = 'CREATE TABLE IF NOT EXISTS attack_log_config (id INTEGER PRIMARY KEY CHECK (id=1), enabled INTEGER NOT NULL DEFAULT 0, sources_json TEXT NOT NULL DEFAULT \'[]\')'


def load_attack_config():
    init_history()
    with sqlite3.connect(HISTORY_DB, timeout=30) as db:
        db.execute(ATTACK_SCHEMA)
        row = db.execute('SELECT enabled, sources_json FROM attack_log_config WHERE id=1').fetchone()
    try:
        sources = json.loads(row[1]) if row else []
    except ValueError:
        sources = []
    return {'enabled': bool(row and row[0]), 'sources': sources}


@app.get('/api/security/ids-ips')
def security_ids_ips():
    """Return IDS evidence from configured logs and the IPS firewall readiness/audit state."""
    return jsonify(security_controls_mod.snapshot(ATTACK.snapshot(since=0, limit=500), HISTORY_DB))


def _ips_request_is_same_origin():
    origin = request.headers.get('Origin', '')
    host = request.host.lower()
    return host in ('127.0.0.1:8787', 'localhost:8787') and origin in (f'http://{host}',)


@app.post('/api/security/ips/block')
def security_ips_block():
    if not _ips_request_is_same_origin():
        return jsonify(error='Rejected: IPS actions must originate from the local WebGuard dashboard.'), 403
    data = request.get_json(silent=True) or {}
    if data.get('confirm') is not True:
        return jsonify(error='Explicit confirmation is required. No rule was applied.'), 400
    ip = None
    try:
        ip = security_controls_mod.validate_public_ip(data.get('ip', ''))
        rule = security_controls_mod.firewall_block(ip)
        security_controls_mod.record_action(HISTORY_DB, ip, 'BLOCK', rule, 'SUCCESS', 'Manually confirmed Windows Firewall rule.')
        return jsonify(ok=True, state='BLOCKED', ip=ip, rule=rule)
    except (ValueError, PermissionError, RuntimeError) as exc:
        if ip:
            security_controls_mod.record_action(HISTORY_DB, ip, 'BLOCK', security_controls_mod.rule_name(ip), 'FAILED', str(exc))
        return jsonify(error=str(exc)), 400


@app.post('/api/security/ips/unblock')
def security_ips_unblock():
    if not _ips_request_is_same_origin():
        return jsonify(error='Rejected: IPS actions must originate from the local WebGuard dashboard.'), 403
    data = request.get_json(silent=True) or {}
    if data.get('confirm') is not True:
        return jsonify(error='Explicit confirmation is required. No rule was removed.'), 400
    ip = None
    try:
        ip = security_controls_mod.validate_public_ip(data.get('ip', ''), check_allowlist=False)
        rule = security_controls_mod.firewall_unblock(ip)
        security_controls_mod.record_action(HISTORY_DB, ip, 'UNBLOCK', rule, 'SUCCESS', 'Manually confirmed Windows Firewall rule removal.')
        return jsonify(ok=True, state='ALLOWED', ip=ip, rule=rule)
    except (ValueError, PermissionError, RuntimeError) as exc:
        if ip:
            security_controls_mod.record_action(HISTORY_DB, ip, 'UNBLOCK', security_controls_mod.rule_name(ip), 'FAILED', str(exc))
        return jsonify(error=str(exc)), 400


@app.get('/api/attack-logs/config')
def attack_config():
    return jsonify(load_attack_config())


@app.post('/api/attack-logs/config')
def attack_config_save():
    data = request.get_json(silent=True) or {}
    try:
        sources = attack_logs_mod.validate_sources(data.get('sources', []))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    enabled = data.get('enabled') is True
    if enabled and not sources:
        return jsonify(error='Add at least one log file, folder or pattern before starting.'), 400
    init_history()
    with sqlite3.connect(HISTORY_DB, timeout=30) as db:
        db.execute(ATTACK_SCHEMA)
        db.execute('INSERT INTO attack_log_config (id, enabled, sources_json) VALUES (1,?,?) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled, sources_json=excluded.sources_json',
                   (1 if enabled else 0, json.dumps(sources)))
    ATTACK.configure(sources, enabled)
    ATTACK.poll()
    ATTACK.start()
    return jsonify({'enabled': enabled, 'sources': sources})


@app.get('/api/attack-logs/providers')
def attack_log_providers():
    """Report supported real-log adapters and detected formats for configured sources."""
    cfg = load_attack_config()
    with ATTACK._lock:
        statuses = list(ATTACK.status.values())
    return jsonify({
        'enabled': bool(ATTACK.enabled),
        'supported': [
            {'id': 'apache_nginx', 'name': 'Apache / Nginx', 'format': 'Combined / common access log', 'mode': 'Local file, folder or glob'},
            {'id': 'iis', 'name': 'Microsoft IIS', 'format': 'W3C Extended access log', 'mode': 'Local W3C log folder or file'},
            {'id': 'cloudflare', 'name': 'Cloudflare', 'format': 'Logpush JSON Lines (NDJSON)', 'mode': 'Logpush destination synced/mounted as a local file'},
            {'id': 'custom_json', 'name': 'Custom server / proxy', 'format': 'WebGuard normalised JSON Lines', 'mode': 'Local file, folder or glob'},
        ],
        'configured_sources': cfg.get('sources', []),
        'source_status': statuses,
        'note': 'Formats are detected from actual log contents. Cloudflare must deliver Logpush JSON to a file accessible to this WebGuard host. No credentials are stored by this feature.'
    })


@app.get('/api/attack-logs/live')
def attack_live():
    try:
        since = int(request.args.get('since', 0))
    except ValueError:
        since = 0
    return jsonify(ATTACK.snapshot(since=max(0, since)))


@app.get('/api/attack-logs/stream')
def attack_stream():
    """Server-sent event stream for newly observed attack-like access-log events.

    Events are emitted only after the local access-log watcher parses a real appended
    record. The stream does not generate or simulate traffic.
    """
    try:
        cursor = max(0, int(request.headers.get('Last-Event-ID') or request.args.get('since', 0)))
    except (TypeError, ValueError):
        cursor = 0

    def generate():
        nonlocal cursor
        last_heartbeat = time.monotonic()
        yield 'retry: 2000\n: WebGuard live event stream connected\n\n'
        while True:
            snap = ATTACK.snapshot(since=cursor, limit=200)
            if snap.get('seq', 0) < cursor:
                cursor = 0  # watcher sequence restarted with the WebGuard process
                snap = ATTACK.snapshot(since=cursor, limit=200)
            if snap.get('seq', 0) > cursor:
                cursor = snap['seq']
                payload = {'seq': cursor, 'events': snap.get('events', []),
                           'enabled': snap.get('enabled', False)}
                yield f"id: {cursor}\nevent: attack\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n"
                last_heartbeat = time.monotonic()
            elif time.monotonic() - last_heartbeat >= 15:
                yield ': keep-alive\n\n'
                last_heartbeat = time.monotonic()
            time.sleep(0.25)

    return Response(generate(), mimetype='text/event-stream', headers={
        'Cache-Control': 'no-cache, no-transform',
        'X-Accel-Buffering': 'no',
        'Connection': 'keep-alive'
    })


@app.get('/api/attack-insights')
def attack_insights():
    """Closer-look list and attacked-path matches from the in-memory attack events and the latest scans (read-only)."""
    targets = MONITOR.overview().get('targets', [])
    scans = [rows[0] for rows in _latest_scans(1).values()]
    hosts = {incident_queue_mod.site_key(t.get('url', '')) for t in targets} | {incident_queue_mod.site_key(sc.get('base_url', '')) for sc in scans}
    events = ATTACK.recent_events()
    look = attack_insights_mod.closer_look(events)
    matches = attack_insights_mod.attacks_vs_scan(events, scans, hosts)
    return jsonify(enabled=ATTACK.enabled, events_in_memory=len(events), closer_look=look, matches=matches,
                   note='Based on attack-like requests found in your own access logs (held in memory, lost on restart) and your latest saved scans. '
                        'A normal HTTP status does not prove an attack worked, and a path match is a lead, not proof of compromise. '
                        'Name each log source after the site\'s hostname (for example "shop.example.org") so matches are limited to the right site.')


@app.get('/api/attack-heatmap')
def attack_heatmap():
    """Attack-like requests per day and hour (UTC) from the in-memory attack events (read-only)."""
    try:
        days = int(request.args.get('days', 7))
    except ValueError:
        days = 7
    out = attack_heatmap_mod.build(ATTACK.recent_events(), days=days)
    out.update(enabled=ATTACK.enabled, events_in_memory=len(ATTACK.recent_events()),
               note='Counts attack-like requests found in your own access logs, by UTC hour. Events are held in memory and are lost '
                    'when WebGuard restarts, so empty cells mean none were recorded while the watcher was running.')
    return jsonify(out)


@app.get('/api/attack-map/pulse')
def attack_map_pulse():
    """Per-minute attack rate, pressure level, country leaderboard and 2xx/3xx leads from in-memory attack events (read-only)."""
    try:
        minutes = int(request.args.get('minutes', 60))
    except ValueError:
        minutes = 60
    geo_peek = ATTACK.geo.peek if ATTACK.geo else None
    out = attack_pulse_mod.build(ATTACK.recent_events(), geo_peek=geo_peek, minutes=minutes)
    out.update(enabled=ATTACK.enabled,
               note='Built from attack-like requests in your own access logs, held in memory (lost on restart). Pressure compares the last 5 minutes '
                    'with the earlier hourly pace. A lead is an injection or file-probe request that got a 2xx/3xx answer: worth reviewing, not proof it worked. '
                    'Locations are approximate IP geolocation, not attacker identity.')
    return jsonify(out)


@app.get('/api/campaigns')
def attack_campaigns():
    """Likely attacker campaigns from the in-memory attack events plus cached network lookups (read-only, no network access).
    ?id=<campaign id>&format=csv|txt exports one campaign's source IPs for your own blocklist or ticket."""
    with sqlite3.connect(HISTORY_DB) as db:
        infos = attacker_profile_mod.load_infos(db)
    out = campaigns_mod.build(ATTACK.recent_events(), infos, ATTACK.geo.peek if ATTACK.geo else None)
    out['enabled'] = ATTACK.enabled
    out['lookups_cached'] = sum(1 for i in infos.values() if i.get('resolved'))
    fmt, cid = request.args.get('format', 'json'), request.args.get('id', '')
    if fmt in ('csv', 'txt'):
        camp = next((c for c in out['campaigns'] if c['id'] == cid), None)
        if not camp:
            return jsonify(error='That campaign is not in the current view. Campaigns are rebuilt from live events; refresh and try again.'), 404
        rows = campaigns_mod.ioc_rows(camp)
        if fmt == 'txt':
            body = '# %s (%s confidence) - leads from your own logs, not attribution. Review before blocking: shared hosting/VPN/NAT can hit innocent users.\n%s\n' % (
                camp['name'], camp['confidence'], '\n'.join(r['ip'] for r in rows))
            mime = 'text/plain'
        else:
            import csv, io
            buf = io.StringIO()
            w = csv.DictWriter(buf, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
            body, mime = buf.getvalue(), 'text/csv'
        _audit('campaign_export', camp['id'], {'format': fmt, 'sources': len(rows)})
        return Response(body, mimetype=mime, headers={'Content-Disposition': 'attachment; filename=webguard_%s_%s.%s' % (camp['name'].replace(' ', '_').lower(), camp['id'], fmt)})
    return jsonify(out)


@app.get('/api/digital-trust')
def digital_trust_intelligence():
    """Dependency trust and exposure drift, derived only from saved website scans."""
    pairs = []
    for base, rows in _latest_scans(2).items():
        pairs.append({'latest': rows[0], 'previous': rows[1] if len(rows) > 1 else None})
    return jsonify(digital_trust_mod.build(pairs))


@app.get('/api/sentinel/intelligence')
def sentinel_intelligence():
    """Evidence-led behaviour, graph and timeline from existing live logs and stored records."""
    events = ATTACK.recent_events()
    scans = [rows[0] for rows in _latest_scans(25).values() if rows]
    try:
        incidents, _workflow = _queue_items()
    except Exception:
        incidents = []
    return jsonify(sentinel_intel_mod.build(events, scans=scans, incidents=incidents))


@app.get('/api/security-analyst')
def security_analyst():
    """Read-only explainable analysis of existing access-log, scan and incident evidence."""
    events = ATTACK.recent_events()
    scans = [rows[0] for rows in _latest_scans(1).values() if rows]
    items, _workflow = _queue_items()
    result = security_analyst_mod.analyze(events, scans=scans, incidents=items)
    result['log_watcher_enabled'] = ATTACK.enabled
    result['generated_utc'] = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())
    return jsonify(result)


SOURCE_MATCH_CACHE = {'expires': 0, 'indicators': None, 'notes': []}
SOURCE_MATCH_LOCK = threading.Lock()

@app.get('/api/threat-intel/source-correlations')
def threat_source_correlations():
    """Match observed public access-log source IPs to the cached public Feodo feed."""
    now = time.time()
    with SOURCE_MATCH_LOCK:
        if SOURCE_MATCH_CACHE['indicators'] is None or now >= SOURCE_MATCH_CACHE['expires']:
            args = types.SimpleNamespace(no_blocklist_de=True, geolocate=0)
            indicators, notes = threat_intel_mod.collect(args)
            SOURCE_MATCH_CACHE.update({'indicators': indicators, 'notes': notes, 'expires': now + 300})
        indicators = SOURCE_MATCH_CACHE['indicators'] or []
        notes = list(SOURCE_MATCH_CACHE['notes'])
    if not indicators:
        return jsonify(error='No threat-feed indicators are currently available.', notes=notes,
                       feed='Feodo Tracker', updated_utc=None), 503
    geo = getattr(ATTACK, 'geo', None)
    result = source_intel_mod.correlate_attack_sources(
        ATTACK.recent_events(), indicators, now=now, window_seconds=86400,
        geo_lookup=(lambda ip: geo.peek(ip)) if geo else None
    )
    result.update({
        'feed': 'Feodo Tracker',
        'feed_indicators': len(indicators),
        'feed_updated_utc': time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(now)),
        'feed_refresh_seconds': 300,
        'log_watcher_enabled': bool(ATTACK.enabled),
        'notes': notes,
    })
    return jsonify(result)


@app.get('/api/attack-logs/note')
def attack_note():
    return jsonify(note='Built only from the log files you configure: every point is a real request in your logs. A match means the request '
                        'looks like an attack attempt, not that it worked; check the status code. Public source IPs are sent to ipwho.is for '
                        'approximate location. If a CDN or proxy sits in front of your site, logs may show its IP instead of the visitor.')

# ---- Data housekeeping: size, retention, backup and restore (see housekeeping.py) -------------------------
def _hk_db():
    init_history()
    db = sqlite3.connect(HISTORY_DB, timeout=30)
    return db


def _hk_payload(db):
    out = housekeeping_mod.stats(db, HISTORY_DB, BACKUP_DIR)
    out['settings'] = housekeeping_mod.get_settings(db)
    out['backup_folder'] = str(BACKUP_DIR)
    return out


@app.get('/api/housekeeping')
def housekeeping_status():
    db = _hk_db()
    try:
        with db:
            return jsonify(_hk_payload(db))
    finally:
        db.close()


@app.post('/api/housekeeping/settings')
def housekeeping_settings():
    data = request.get_json(silent=True) or {}
    db = _hk_db()
    try:
        with db:
            housekeeping_mod.set_settings(db, data.get('scan_keep_days'), data.get('check_keep_days'))
            return jsonify(_hk_payload(db))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    finally:
        db.close()


@app.post('/api/housekeeping/prune')
def housekeeping_prune():
    db = _hk_db()
    try:
        with db:
            removed = housekeeping_mod.prune(db)
    finally:
        db.close()
    if removed['scans'] or removed['monitor_checks']:
        housekeeping_mod.vacuum(HISTORY_DB)
    db = _hk_db()
    try:
        with db:
            payload = _hk_payload(db)
    finally:
        db.close()
    payload['removed'] = removed
    return jsonify(payload)


@app.post('/api/housekeeping/backup')
def housekeeping_backup():
    try:
        made = housekeeping_mod.create_backup(HISTORY_DB, BACKUP_DIR)
    except (OSError, sqlite3.Error) as exc:
        return jsonify(error='Backup failed: ' + str(exc)[:200]), 500
    db = _hk_db()
    try:
        with db:
            payload = _hk_payload(db)
    finally:
        db.close()
    payload['created'] = made
    return jsonify(payload)


@app.get('/api/housekeeping/backup/<name>')
def housekeeping_download(name):
    try:
        housekeeping_mod.backup_path(BACKUP_DIR, name)
    except ValueError as exc:
        return jsonify(error=str(exc)), 404
    return send_from_directory(BACKUP_DIR, name, as_attachment=True)


@app.post('/api/housekeeping/restore')
def housekeeping_restore():
    data = request.get_json(silent=True) or {}
    if data.get('confirm') is not True:
        return jsonify(error='Restore must be confirmed.'), 400
    try:
        result = housekeeping_mod.restore_backup(HISTORY_DB, BACKUP_DIR, data.get('name'))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except (OSError, sqlite3.Error) as exc:
        return jsonify(error='Restore failed: ' + str(exc)[:200]), 500
    db = _hk_db()
    try:
        with db:
            payload = _hk_payload(db)
    finally:
        db.close()
    payload['restored'] = result
    return jsonify(payload)


def retention_worker():
    """Apply saved retention settings a few minutes after start and then every six hours (no-op while both are 0)."""
    time.sleep(120)
    while True:
        try:
            db = _hk_db()
            try:
                with db:
                    removed = housekeeping_mod.prune(db) if any(
                        (housekeeping_mod.get_settings(db)['scan_keep_days'], housekeeping_mod.get_settings(db)['check_keep_days'])) else None
            finally:
                db.close()
            if removed and (removed['scans'] or removed['monitor_checks']):
                housekeeping_mod.vacuum(HISTORY_DB)
        except Exception:
            pass
        time.sleep(6 * 3600)


# ---- Email spoofing protection: SPF / DMARC (see email_auth.py) ----------------------------------------------
EMAIL_AUTH_CACHE = {}
EMAIL_AUTH_TTL = 600
EMAIL_AUTH_LOCK = threading.Lock()


def _email_check(host, refresh=False):
    now = time.time()
    with EMAIL_AUTH_LOCK:
        hit = EMAIL_AUTH_CACHE.get(host)
    if hit and not refresh and now - hit[0] < EMAIL_AUTH_TTL:
        return hit[1]
    result = email_auth_mod.check_domain(host)
    result['checked_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    if result['verdict'] != 'unknown':              # do not cache a failed lookup
        with EMAIL_AUTH_LOCK:
            EMAIL_AUTH_CACHE[host] = (now, result)
    return result


@app.get('/api/email-auth')
def email_auth():
    """SPF/DMARC check for one site (?site=host) or every known site. Makes DNS-over-HTTPS TXT lookups."""
    hosts = set(_target_hosts().values())
    hosts |= {incident_queue_mod.site_key(base) for base in _latest_scans(1)}
    known = sorted(h for h in hosts if h)
    refresh = request.args.get('refresh') == '1'
    wanted = incident_queue_mod.site_key(request.args.get('site', '')) if request.args.get('site') else None
    if wanted:
        if wanted not in known:
            return jsonify(error='No monitor or saved scan exists for that site.'), 404
        known = [wanted]
    results = []
    if known:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda h: _email_check(h, refresh), known))
    return jsonify(sites=results, note='SPF and DMARC are public DNS records. Lookups go to a public DNS-over-HTTPS resolver '
                                       '(cloudflare-dns.com), which sees the domain names. If a domain sends no email, "v=spf1 -all" and a '
                                       'DMARC "p=reject" policy is the safest setup. Nested SPF includes are not expanded.')

# Lightweight live monitoring (separate from the bounded crawler); see monitor.py.
MONITOR = monitor_mod.Monitor(HISTORY_DB)
monitor_mod.register_routes(app, MONITOR, lambda u: public_host(u), clean_url)

THREAT_CORRELATION_CACHE = {"expires": 0, "payload": None}
THREAT_CORRELATION_LOCK = threading.Lock()

@app.get('/api/threat-intel/correlations')
def threat_correlations():
    """Compare active monitor DNS observations with the Feodo public indicator feed."""
    now = time.time()
    with THREAT_CORRELATION_LOCK:
        cached = THREAT_CORRELATION_CACHE.get('payload')
        if cached and now < THREAT_CORRELATION_CACHE.get('expires', 0):
            return jsonify(cached)
        args = types.SimpleNamespace(no_blocklist_de=True, geolocate=0)
        indicators, notes = threat_intel_mod.collect(args)
        targets = MONITOR.overview().get('targets', [])
        matches = threat_correlation_mod.correlate_targets(targets, indicators)
        stamp = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())
        with sqlite3.connect(HISTORY_DB) as db:
            db.row_factory = sqlite3.Row
            db.execute("CREATE TABLE IF NOT EXISTS threat_correlations (id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER, url TEXT NOT NULL, ip TEXT NOT NULL, first_seen_utc TEXT NOT NULL, last_seen_utc TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', evidence_json TEXT NOT NULL, UNIQUE(target_id, ip))")
            # Do not clear prior matches when a feed request failed or returned no data.
            if indicators:
                db.execute("UPDATE threat_correlations SET status='cleared' WHERE status='open'")
            for match in matches:
                db.execute("INSERT INTO threat_correlations (target_id,url,ip,first_seen_utc,last_seen_utc,status,evidence_json) VALUES (?,?,?,?,?,'open',?) ON CONFLICT(target_id,ip) DO UPDATE SET url=excluded.url,last_seen_utc=excluded.last_seen_utc,status='open',evidence_json=excluded.evidence_json",
                    (match.get('target_id'), match.get('url') or 'Unknown target', match['ip'], stamp, stamp, json.dumps(match, sort_keys=True)))
            history = [dict(row) for row in db.execute('SELECT * FROM threat_correlations ORDER BY id DESC LIMIT 100').fetchall()]
        payload = {"matches": matches, "match_count": len(matches), "monitored_targets": len(targets),
                   "feed_indicators": len(indicators), "checked_utc": stamp, "notes": notes,
                   "history": history,
                   "disclaimer": "A feed match is an indicator for investigation, not proof of compromise. CDN/shared hosting IPs can create false positives."}
        THREAT_CORRELATION_CACHE.update({"payload": payload, "expires": now + 300})
        return jsonify(payload)


# Investigation Engine (see investigation/ and INVESTIGATION_ENGINE.md). One-way, read-only bridges into the
# existing monitor, attack-log, geolocation and threat-feed code; it has its own routes and its own tables.
import investigation as investigation_pkg
from concurrent.futures import ThreadPoolExecutor
from investigation import store as inv_store
from investigation import queue_bridge as inv_queue_bridge
from investigation.core import REGISTRY as inv_REGISTRY, TargetError as inv_TargetError, investigate as inv_investigate, parse_target as inv_parse_target
from investigation.selftest import run_selftest as inv_run_selftest
import attacker_profile as attacker_profile_mod
import audit_log as audit_log_mod
from investigation.graph import build_graph as inv_build_graph
from investigation.routes import register_routes as register_investigation_routes
from investigation.shared import build_bridges as build_investigation_bridges


def make_investigation_context():
    bridges = build_investigation_bridges(
        attack=ATTACK, monitor=MONITOR, geolocate=monitor_mod.geolocate_public_ip,
        collect_feed=threat_intel_mod.collect, site_key=incident_queue_mod.site_key)
    return investigation_pkg.Context(
        guard=public_host, tls_analyze=lambda h, p, t: cert_intel.to_dict(cert_intel.analyze(h, p, t)), **bridges)


register_investigation_routes(app, lambda: HISTORY_DB, make_investigation_context)


# ---- Investigation links: source self-test and attacker network profiles ---------------------------------------
_SELFTEST_LOCK = threading.Lock()
_PROFILE_SLOTS = threading.BoundedSemaphore(2)


@app.post('/api/investigation/selftest')
def investigation_selftest():
    """Check each public data source with a harmless known domain and IP. Stores nothing."""
    if not _SELFTEST_LOCK.acquire(blocking=False):
        return jsonify(error='A self-test is already running.'), 429
    try:
        out = inv_run_selftest(make_investigation_context())
        _audit('source_selftest', '', out.get('summary'))
        return jsonify(out)
    finally:
        _SELFTEST_LOCK.release()


def _observed_attacker(ip):
    """(ip, events, error response) - profiles exist only for public IPs that appear in the attack events held in memory."""
    ip = str(ip or '').strip()
    if not attacker_profile_mod.is_public(ip):
        return None, None, (jsonify(error='Enter a public IP address.'), 400)
    events = ATTACK.recent_events()
    if not any(e.get('ip') == ip for e in events):
        return None, None, (jsonify(error='That IP is not among the attack events currently held in memory.'), 404)
    return ip, events, None


def _profile_payload(ip, events, case_id=None):
    with sqlite3.connect(HISTORY_DB) as db:
        infos = attacker_profile_mod.load_infos(db)
    groups = attacker_profile_mod.network_groups(events, infos)
    mine = next((g for g in groups['groups'] if any(i['ip'] == ip for i in g['ips']) and g['shared']), None)
    return {'summary': attacker_profile_mod.summarize_ip(events, ip), 'network': infos.get(ip), 'shared_network': mine, 'case_id': case_id,
            'note': 'Network lookups send the IP to public services (Cloudflare DNS-over-HTTPS, Team Cymru, rdap.org and the location provider). '
                    'A shared network is a lead, not proof of one actor; IP location and ownership are approximate.'}


@app.get('/api/attacker-profile')
def attacker_profile():
    ip, events, err = _observed_attacker(request.args.get('ip'))
    return err if err else jsonify(_profile_payload(ip, events))


@app.post('/api/attacker-profile/investigate')
def attacker_profile_investigate():
    """User-confirmed passive lookup (network owner, location, threat feed) of one observed attacker IP; saved as a case."""
    if not request.is_json:
        return jsonify(error='Send JSON: {"ip": "..."}'), 415
    ip, events, err = _observed_attacker((request.get_json(silent=True) or {}).get('ip'))
    if err:
        return err
    if not _PROFILE_SLOTS.acquire(blocking=False):
        return jsonify(error='Two lookups are already running. Try again shortly.'), 429
    try:
        case, info = attacker_profile_mod.run_lookup(ip, make_investigation_context(), inv_investigate, inv_parse_target)
    except Exception as exc:
        return jsonify(error=f'The lookup could not be completed ({type(exc).__name__}). This is a failed lookup, not proof there is nothing to find.'), 502
    finally:
        _PROFILE_SLOTS.release()
    inv_store.save_case(HISTORY_DB, case)
    with sqlite3.connect(HISTORY_DB) as db:
        attacker_profile_mod.save_info(db, ip, info, attacker_profile_mod.stamp())
    _audit('attacker_lookup', ip, {'modules': ['ip_asn', 'geo', 'threat'], 'case_id': case.get('case_id')})
    return jsonify(_profile_payload(ip, events, case.get('case_id')))


@app.get('/api/attacker-profile/groups')
def attacker_profile_groups():
    """Observed attackers grouped by network, from cached lookups only (no network access)."""
    with sqlite3.connect(HISTORY_DB) as db:
        infos = attacker_profile_mod.load_infos(db)
    return jsonify(attacker_profile_mod.network_groups(ATTACK.recent_events(), infos))


@app.post('/api/attacker-profile/networks')
def attacker_profile_networks():
    """User-confirmed bulk lookup of the busiest observed attacker IPs that have no cached network record yet."""
    if not request.is_json:
        return jsonify(error='Send JSON (an empty object is fine).'), 415
    events = ATTACK.recent_events()
    with sqlite3.connect(HISTORY_DB) as db:
        known = attacker_profile_mod.load_infos(db)
    todo = [ip for ip in attacker_profile_mod.attacker_ips(events) if ip not in known][:attacker_profile_mod.BULK_LIMIT]
    if not _PROFILE_SLOTS.acquire(blocking=False):
        return jsonify(error='Two lookups are already running. Try again shortly.'), 429
    try:
        def one(ip):
            try:
                return ip, attacker_profile_mod.run_lookup(ip, make_investigation_context(), inv_investigate, inv_parse_target,
                                                           modules=('ip_asn', 'geo'))[1]
            except Exception as exc:                      # one failed lookup must not lose the others
                return ip, {'ip': ip, 'resolved': False, 'errors': [f'{type(exc).__name__}: {str(exc)[:120]}']}
        with ThreadPoolExecutor(max_workers=3) as pool:
            looked = list(pool.map(one, todo))
    finally:
        _PROFILE_SLOTS.release()
    with sqlite3.connect(HISTORY_DB) as db:
        for ip, info in looked:
            attacker_profile_mod.save_info(db, ip, info, attacker_profile_mod.stamp())
        infos = attacker_profile_mod.load_infos(db)
    out = attacker_profile_mod.network_groups(events, infos)
    _audit('attacker_networks_bulk', '', {'ips_looked_up': len(looked)})
    out['looked_up'] = len(looked)
    out['remaining'] = max(0, len([ip for ip in attacker_profile_mod.attacker_ips(events) if ip not in infos]))
    return jsonify(out)


# ---- Link map (OSINT relationship graph) and audit log ------------------------------------------------------
def _audit(action, target='', detail=None):
    """Append one audit entry; auditing must never break the action it records."""
    try:
        with sqlite3.connect(HISTORY_DB) as db:
            audit_log_mod.record(db, action, target, detail)
    except Exception:
        pass


@app.after_request
def _audit_investigation_actions(resp):
    try:
        if request.method == 'POST' and request.path == '/api/investigation/run' and resp.status_code == 200:
            body = request.get_json(silent=True) or {}
            _audit('investigation_run', str(body.get('target', '')), {'modules': body.get('modules') or 'all', 'authorized': body.get('authorized') is True})
        elif request.method == 'DELETE' and request.path.startswith('/api/investigation/cases/') and resp.status_code == 200:
            _audit('investigation_deleted', request.path.rsplit('/', 1)[-1])
    except Exception:
        pass
    return resp


@app.get('/api/audit')
def audit_entries():
    """Newest audit entries as JSON, or as a CSV download with ?format=csv."""
    try:
        limit = int(request.args.get('limit', 100))
    except ValueError:
        return jsonify(error='limit must be a number.'), 400
    with sqlite3.connect(HISTORY_DB) as db:
        rows = audit_log_mod.recent(db, limit)
    if request.args.get('format') == 'csv':
        return Response(audit_log_mod.to_csv(rows), mimetype='text/csv', headers={'Content-Disposition': 'attachment; filename=webguard_audit_log.csv'})
    return jsonify(entries=rows, actor=audit_log_mod.actor(),
                   note='WebGuard has no user accounts: the actor is the computer login that runs WebGuard. Entries cannot be edited or deleted from the dashboard.')


def _domain_cases_for(target, limit=12):
    rows = [r for r in inv_store.list_cases(HISTORY_DB, 200) if r['kind'] == 'domain' and str(r['target']).lower() == target][:limit]
    out = []
    for r in rows:
        if r['case_id'] not in _INV_CASE_CACHE:
            case = inv_store.get_case(HISTORY_DB, r['case_id'])
            if case:
                _INV_CASE_CACHE[r['case_id']] = case
        if r['case_id'] in _INV_CASE_CACHE:
            out.append(_INV_CASE_CACHE[r['case_id']])
    return out


def _link_graph(target):
    cases = _domain_cases_for(target)
    with sqlite3.connect(HISTORY_DB) as db:
        infos = attacker_profile_mod.load_infos(db)
    return inv_build_graph(cases, ip_infos=infos)


@app.get('/api/link-map/targets')
def link_map_targets():
    """Domains that have at least one saved investigation (the maps that can be drawn)."""
    seen = {}
    for r in inv_store.list_cases(HISTORY_DB, 200):
        if r['kind'] == 'domain':
            t = seen.setdefault(str(r['target']).lower(), {'target': str(r['target']).lower(), 'cases': 0, 'latest_utc': r['created_utc']})
            t['cases'] += 1
    return jsonify(targets=sorted(seen.values(), key=lambda t: t['latest_utc'], reverse=True))


@app.get('/api/link-map')
def link_map():
    target = str(request.args.get('target', '')).strip().lower()
    if not target:
        return jsonify(error='Choose an investigated domain.'), 400
    graph = _link_graph(target)
    if not graph['target']:
        return jsonify(error='No saved investigation exists for that domain. Run one in the Investigate tab first.'), 404
    return jsonify(graph)


@app.post('/api/link-map/networks')
def link_map_networks():
    """User-confirmed passive network lookup for up to 12 IPs of this domain's map that have no network record yet."""
    if not request.is_json:
        return jsonify(error='Send JSON: {"target": "..."}'), 415
    target = str((request.get_json(silent=True) or {}).get('target', '')).strip().lower()
    graph = _link_graph(target) if target else {'target': None}
    if not graph['target']:
        return jsonify(error='No saved investigation exists for that domain.'), 404
    todo = [ip for ip in graph['summary']['ips_without_network_list'] if attacker_profile_mod.is_public(ip)][:attacker_profile_mod.BULK_LIMIT]
    if not _PROFILE_SLOTS.acquire(blocking=False):
        return jsonify(error='Two lookups are already running. Try again shortly.'), 429
    try:
        def one(ip):
            try:
                return ip, attacker_profile_mod.run_lookup(ip, make_investigation_context(), inv_investigate, inv_parse_target, modules=('ip_asn', 'geo'))[1]
            except Exception as exc:
                return ip, {'ip': ip, 'resolved': False, 'errors': [f'{type(exc).__name__}: {str(exc)[:120]}']}
        with ThreadPoolExecutor(max_workers=3) as pool:
            looked = list(pool.map(one, todo))
    finally:
        _PROFILE_SLOTS.release()
    with sqlite3.connect(HISTORY_DB) as db:
        for ip, info in looked:
            attacker_profile_mod.save_info(db, ip, info, attacker_profile_mod.stamp())
    _audit('link_map_lookup', target, {'ips_looked_up': len(looked)})
    out = _link_graph(target)
    out['looked_up'] = len(looked)
    return jsonify(out)



# ---- Threat Intelligence Engine 1.0 (see ti_engine.py): indicators from YOUR logs and scans, checked against feeds and opt-in providers ----------
TI_ENRICHER = ti_engine_mod.Enricher()


def _ti_fusion_payload():
    now = time.time()
    with INTEL_FUSION_LOCK:
        cached = INTEL_FUSION_CACHE.get("payload")
        if cached and now < INTEL_FUSION_CACHE.get("expires", 0):
            return cached
        payload = intel_fusion_mod.collect()
        INTEL_FUSION_CACHE.update({"payload": payload, "expires": now + 300})
        return payload


def _ti_ip_hits(hours=24):
    from collections import Counter
    cutoff = time.time() - hours * 3600
    hits = {}
    for e in ATTACK.recent_events():
        if e['ts'] < cutoff:
            continue
        h = hits.setdefault(e['ip'], {'count': 0, 'severity': 'low', 'types': Counter(), 'last_ts': 0, 'sites': set(), 'ok200': 0})
        h['count'] += 1
        h['types'].update(e['types'])
        h['sites'].add(e['site'])
        h['last_ts'] = max(h['last_ts'], e['ts'])
        if attack_logs_mod.SEV_RANK[e['severity']] > attack_logs_mod.SEV_RANK[h['severity']]:
            h['severity'] = e['severity']
        if str(e['status']).startswith('2'):
            h['ok200'] += 1
    return hits


def _ti_domains():
    out = {}
    for base, rows in _latest_scans(1).items():
        inv = (rows[0] if rows else {}).get('third_party') or {}
        own = urlsplit(base).hostname or ''
        for d in inv.get('domains') or []:
            host = str(d.get('domain') or '').lower()
            if not host or host == own or host.endswith('.' + own):
                continue
            o = out.setdefault(host, {'sites': set(), 'pages': 0, 'scripts': 0})
            o['sites'].add(base)
            o['pages'] = max(o['pages'], int(d.get('pages') or 0))
            o['scripts'] += int(d.get('scripts') or 0)
    return out


OSINT_GEO = attack_logs_mod.GeoResolver(monitor_mod.geolocate_public_ip)
OSINT_TF = {"expires": 0, "items": [], "status": None}
OSINT_LOCK = threading.Lock()


def _osint_threatfox():
    """ThreatFox recent IOCs (needs the free abuse.ch key, the same one as URLhaus). Fetched at most every five minutes, as abuse.ch asks."""
    now = time.time()
    with OSINT_LOCK:
        if OSINT_TF["status"] and now < OSINT_TF["expires"]:
            return OSINT_TF["items"], OSINT_TF["status"]
        stamp = ti_engine_mod.utc_iso(now)
        try:
            key = intel_fusion_mod.urlhaus_key()
        except LookupError:
            key = ""
            status = osint_live_mod.source_status("ThreatFox", "error", 0, stamp, "The abuse.ch key text looks wrong. Check urlhaus_key.txt.")
            items = []
        else:
            if not key:
                items, status = [], osint_live_mod.source_status("ThreatFox", "needs_key", 0, None, "Needs your free abuse.ch key: paste it into urlhaus_key.txt and restart WebGuard.")
            else:
                try:
                    items = osint_live_mod.threatfox_items(osint_live_mod.fetch_threatfox(key, 1))
                    status = osint_live_mod.source_status("ThreatFox", "online", len(items), stamp, "Recent indicators (last day). abuse.ch regenerates this about every 5 minutes.")
                except PermissionError:
                    items, status = [], osint_live_mod.source_status("ThreatFox", "error", 0, stamp, "abuse.ch rejected the key. Check urlhaus_key.txt.")
                except Exception as exc:
                    items, status = [], osint_live_mod.source_status("ThreatFox", "error", 0, stamp, "Could not collect: " + type(exc).__name__)
        OSINT_TF.update({"expires": now + (300 if status["state"] == "online" else 120), "items": items, "status": status})
        return items, status


def _ti_detect():
    payload = _ti_fusion_payload()
    tf_items, _ = _osint_threatfox()
    merged = dict(payload)
    merged["records"] = list(payload.get("records", [])) + osint_live_mod.extra_feed_records(tf_items)
    feed = ti_engine_mod.feed_index(merged)
    dets = ti_engine_mod.build_detections(_ti_ip_hits(), _ti_domains(), feed, TI_ENRICHER)
    return payload, dets


@app.get('/api/ti/osint-live')
def ti_osint_live():
    """Newest open-source indicators (Feodo Tracker, URLhaus, ThreatFox), newest first. Near real time: feeds update about every five minutes."""
    payload = _ti_fusion_payload()
    tf_items, tf_status = _osint_threatfox()
    now = time.time()
    rows = osint_live_mod.stream(osint_live_mod.feed_items(payload) + tf_items, OSINT_GEO.get, now, limit=120)
    sources = []
    for f in payload.get('feeds', []):
        if f.get('name') in ('Feodo Tracker', 'URLhaus'):
            sources.append(osint_live_mod.source_status(f['name'], 'online' if f.get('status') == 'online' else 'error', f.get('records', 0), payload.get('updated_utc'),
                                                        f.get('error') or 'Regenerated about every 5 minutes.'))
    sources.append(tf_status)
    recent = {}
    for r in rows:
        if r['age_seconds'] is not None and r['age_seconds'] <= 3600:
            recent[r['source']] = recent.get(r['source'], 0) + 1
    return jsonify(items=rows, sources=sources, new_last_hour=recent, updated_utc=ti_engine_mod.utc_iso(now), refresh_seconds=30,
                   note='Near real time: these open feeds update about every five minutes, and WebGuard asks them no more often than that. No open feed shows every threat on the internet. Positions are approximate (from the IP address).')


@app.get('/api/ti/detections')
def ti_detections():
    """Indicators found in your attack logs and scans, each with label, score, sources and when each source was last updated. Read-only."""
    payload, dets = _ti_detect()
    out = []
    for d in dets:
        d = dict(d)
        d['last_seen_utc'] = ti_engine_mod.utc_iso(d['last_ts']) if d.get('last_ts') else None
        d.pop('last_ts', None)
        out.append(d)
    return jsonify(indicators=out, summary=ti_engine_mod.summarize(dets), providers=TI_ENRICHER.status(),
                   feeds=list(payload.get('feeds', [])) + [dict(name='ThreatFox', status={'online': 'online', 'needs_key': 'needs key'}.get(_osint_threatfox()[1]['state'], 'error'), records=_osint_threatfox()[1]['records'], description='Recent indicators of compromise', error=(None if _osint_threatfox()[1]['state'] == 'online' else _osint_threatfox()[1]['note']))], feed_updated_utc=payload.get('updated_utc'), attack_logs_enabled=bool(ATTACK.enabled),
                   updated_utc=ti_engine_mod.utc_iso(),
                   notice='Labels: confirmed = an authoritative feed lists it or two strong provider signals agree; suspicious = some signs; clear = checked, nothing reported; unverified = no data yet. A score is a guide, not a verdict.')


@app.get('/api/ti/attack-matrix')
def ti_attack_matrix():
    """MITRE ATT&CK techniques matched from your own attack logs (and malicious third-party domains), with evidence."""
    _, dets = _ti_detect()
    labels = {d['indicator']: d['label'] for d in dets}
    return jsonify(ti_engine_mod.attack_matrix(ATTACK.recent_events(), dets, time.time(), label_of=lambda ip: labels.get(ip)))


# ---- WebGuard 6.2.0 Live Motion Intelligence (real events only; see lmi_events.py) ----
import lmi_events as lmi_mod


def _lmi_queue():
    items, _ = _queue_items()
    return incident_queue_mod.summarize([i for i in items if i['status'] in ('open', 'assigned')])


def _lmi_grades():
    grades, _ = _compute_grades()
    return [g.get('score') for g in grades]


def _lmi_scan_count():
    with sqlite3.connect(HISTORY_DB, timeout=10) as db:
        return db.execute('SELECT COUNT(*) FROM scans').fetchone()[0]


def _lmi_blocked():
    with sqlite3.connect(HISTORY_DB, timeout=10) as db:
        return len(blocklist_mod.entries(db))


LMI_BUS = lmi_mod.EventBus()
LMI = lmi_mod.Collector(LMI_BUS, dict(monitor=MONITOR.overview, attack=ATTACK.snapshot, scan=live_snapshot,
                                      queue=_lmi_queue, grades=_lmi_grades, scans=_lmi_scan_count, blocked=_lmi_blocked))
lmi_mod.register(app, LMI_BUS, LMI)


if __name__ == '__main__':
    sys.exit('Start WebGuard with START_WEBGUARD.bat (login and license are required).')
