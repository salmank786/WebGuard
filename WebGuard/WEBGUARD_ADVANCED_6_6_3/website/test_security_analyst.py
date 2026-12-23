# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import security_analyst as sa


def ev(ts, ip='203.0.113.10', site='shop.example.org', path='/search', status=200, types=None, replay=False):
    return {'ts': ts, 'ip': ip, 'site': site, 'path': path, 'status': status,
            'types': types or ['sql_injection'], 'replay': replay}


def test_no_data_is_empty_and_explained():
    d = sa.analyze([], now=1000)
    assert d['events_analysed'] == 0
    assert d['insights'] == []
    assert 'No external AI service' in d['data_policy']


def test_source_burst_and_multi_category():
    events = [ev(950 + i, types=['sql_injection'] if i % 2 else ['xss']) for i in range(6)]
    d = sa.analyze(events, now=1000)
    titles = {x['title'] for x in d['insights']}
    assert 'Concentrated suspicious request burst' in titles
    assert 'Multiple attack techniques from one source' in titles


def test_success_response_is_not_claimed_as_compromise():
    d = sa.analyze([ev(990, status=200)], now=1000)
    item = next(x for x in d['insights'] if x['key'].startswith('payload2xx|'))
    assert 'does not establish' in item['summary']
    assert item['severity'] == 'High'


def test_replay_and_out_of_window_excluded():
    d = sa.analyze([ev(990, replay=True), ev(-5000, replay=False)], now=1000)
    assert d['events_analysed'] == 0


def test_active_incidents_are_read_only_summary():
    incidents = [{'status': 'open', 'severity': 'High'}, {'status': 'assigned', 'severity': 'Medium'}, {'status': 'closed', 'severity': 'High'}]
    d = sa.analyze([], incidents=incidents, now=1000)
    assert d['summary']['active_incidents'] == 2
    assert d['summary']['high'] == 1
