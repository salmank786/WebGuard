# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Runs the original research pipeline (research_reference/) on its LOCAL test site only.

This links the research project to the WebGuard dashboard. It never contacts a real
website or the real Internet Archive: it builds the local test site and the pretend
archive, serves them on localhost:8000, runs the research scripts in order and returns
the funnel counts, accuracy and charts to the dashboard.
"""
import base64, csv, os, shutil, socket, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
REFERENCE = os.path.normpath(os.path.join(HERE, '..', 'research_reference'))
PORT = 8000  # fixed by common.LOCAL_SITE_URL in the research scripts
STEPS = ['make_local_archive.py', 'find_candidates.py', 'remove_dynamic_urls.py',
         'limit_candidates.py', 'check_alive.py', 'remove_duplicates.py',
         'score_pages.py', 'label_pages.py', 'check_headers.py',
         'measure_accuracy.py', 'draw_funnel.py']
_lock = threading.Lock()


def _read_csv(path):
    with open(path, newline='', encoding='utf-8') as f:
        return list(csv.DictReader(f))


def _png(path):
    if not os.path.exists(path):
        return None
    with open(path, 'rb') as f:
        return 'data:image/png;base64,' + base64.b64encode(f.read()).decode()


def run_evaluation(timeout=300):
    if not os.path.isdir(REFERENCE):
        raise RuntimeError('research_reference folder not found')
    if not _lock.acquire(blocking=False):
        raise RuntimeError('A research evaluation is already running')
    work = tempfile.mkdtemp(prefix='webguard_research_')
    server = None
    try:
        with socket.socket() as s:
            if s.connect_ex(('127.0.0.1', PORT)) == 0:
                raise RuntimeError(f'Port {PORT} is already in use; the research test site needs it')
        shutil.copytree(REFERENCE, work, dirs_exist_ok=True)
        # Safety: the research run must stay local-only.
        common = open(os.path.join(work, 'common.py'), encoding='utf-8').read()
        if 'LOCAL_TEST = True' not in common:
            raise RuntimeError('research_reference/common.py must keep LOCAL_TEST = True')
        started = time.time()
        log = []
        for step in STEPS:
            if step == 'find_candidates.py':   # site and archive exist now: serve them
                server = subprocess.Popen([sys.executable, '-m', 'http.server', str(PORT), '-d', 'site'],
                                          cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(1)
            left = timeout - (time.time() - started)
            if left <= 0:
                raise RuntimeError('Research evaluation timed out')
            r = subprocess.run([sys.executable, step], cwd=work, capture_output=True, text=True,
                               timeout=left, env={**os.environ, 'MPLBACKEND': 'Agg', 'WEBGUARD_WEBSITE_DIR': HERE})
            log.append({'step': step, 'ok': r.returncode == 0})
            if r.returncode != 0:
                raise RuntimeError(f'{step} failed: {(r.stderr or r.stdout)[-300:]}')
        accuracy = _read_csv(os.path.join(work, 'reports', 'accuracy.csv'))
        funnel = _read_csv(os.path.join(work, 'data', 'funnel.csv'))
        labelled = os.path.join(work, 'data', 'labelled.csv')
        flagged = [r for r in _read_csv(labelled)] if os.path.exists(labelled) else []
        return {
            'mode': 'local test site only (no real website or Internet Archive contacted)',
            'steps': log,
            'funnel': [{'step': r['step'], 'count': int(r['count'])} for r in funnel],
            'accuracy': accuracy,
            'accuracy_as_expected': sum(1 for r in accuracy if r.get('result') == 'as expected'),
            'accuracy_total': len(accuracy),
            'labelled_rows': len(flagged),
            'funnel_chart': _png(os.path.join(work, 'reports', 'funnel.png')),
            'headers_chart': _png(os.path.join(work, 'reports', 'security_headers.png')),
            'seconds': round(time.time() - started, 1),
        }
    finally:
        if server:
            server.terminate()
            server.wait(timeout=10)
        shutil.rmtree(work, ignore_errors=True)
        _lock.release()
