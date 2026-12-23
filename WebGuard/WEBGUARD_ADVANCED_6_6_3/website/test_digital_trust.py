# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
import digital_trust


def scan(url, refs, stamp):
    return {'base_url': url, 'started_utc': stamp, 'pages': [
        {'url': url + '/', 'headers': {'content-security-policy': "default-src 'self'"},
         'external_refs': refs}]}


def test_inventory_and_blast_radius():
    result = digital_trust.build([{'latest': scan('https://example.test', [
        {'host': 'cdn.example.net', 'kind': 'script', 'sri': False},
        {'host': 'fonts.example.org', 'kind': 'stylesheet', 'sri': False}], 'now'), 'previous': None}])
    assert result['metrics']['third_party_domains'] == 2
    assert result['metrics']['scripts_without_sri'] == 1
    assert len(result['blast_radius']) == 2
    assert result['available'] is True
    assert any(n['kind'] == 'third-party-domain' for n in result['graph']['nodes'])


def test_drift_compares_observed_references():
    old = scan('https://example.test', [{'host': 'old.cdn.test', 'kind': 'script', 'sri': True}], 'old')
    new = scan('https://example.test', [{'host': 'new.cdn.test', 'kind': 'script', 'sri': False}], 'new')
    result = digital_trust.build([{'latest': new, 'previous': old}])
    drift = result['sites'][0]['drift']
    assert drift['new_domains'] == ['new.cdn.test']
    assert drift['removed_domains'] == ['old.cdn.test']
    assert drift['new_references'] == 1


def test_no_scans_returns_no_data_not_fake_metrics():
    result = digital_trust.build([])
    assert result['available'] is False
    assert result['metrics']['sites_assessed'] == 0
    assert result['domains'] == []
