# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Evidence-led matching of monitored public DNS IPs to threat-feed indicators."""
import ipaddress


def correlate_targets(targets, indicators):
    """Return exact public-IP matches only; a match is an investigation lead, not proof of compromise."""
    index = {}
    for item in indicators:
        try:
            ip = str(ipaddress.ip_address(item.get('ip', '')))
            if ipaddress.ip_address(ip).is_global:
                index.setdefault(ip, []).append({
                    'source': str(item.get('source') or 'Unknown')[:100],
                    'category': str(item.get('category') or 'Unknown')[:100],
                    'country_code': str(item.get('cc') or '')[:2],
                    'last_seen': item.get('last_seen')
                })
        except ValueError:
            continue
    matches = []
    for target in targets:
        for raw_ip in target.get('dns') or []:
            try:
                ip = str(ipaddress.ip_address(raw_ip))
            except ValueError:
                continue
            if ip in index and ipaddress.ip_address(ip).is_global:
                matches.append({
                    'target_id': target.get('id'), 'url': target.get('url'), 'ip': ip,
                    'monitor_state': target.get('state'), 'indicators': index[ip],
                    'match_count': len(index[ip]),
                    'interpretation': 'Exact IP match in a public threat feed; investigate independently. This does not establish compromise.'
                })
    return matches
