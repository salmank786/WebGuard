# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Unified platform registry and evidence-led operational snapshot for WebGuard.

This module deliberately orchestrates existing feature modules rather than merging
them into one large file. It keeps one application boundary and stable contracts.
"""
from datetime import datetime, timezone

MODULES = [
    ("dashboard", "Central dashboard", "Core", "Always available"),
    ("scanner", "Website scanner", "Assessment", "Requires an authorised scan"),
    ("monitoring", "Continuous monitoring", "Monitoring", "Requires at least one configured target"),
    ("attack_map", "Live attack map", "Monitoring", "Requires configured access logs and a monitored site location"),
    ("log_integrations", "Universal log integrations", "Monitoring", "Supports Apache/Nginx, IIS, Cloudflare Logpush JSONL and custom JSONL files"),
    ("ssl_tls", "SSL/TLS intelligence", "Assessment", "Available during scans or certificate checks"),
    ("dns", "DNS intelligence", "Assessment", "Available during monitoring and scans"),
    ("threat_intel", "Threat intelligence", "Intelligence", "Requires network access to configured feeds"),
    ("correlation", "Threat correlation", "Intelligence", "Requires monitored targets and feed indicators"),
    ("incidents", "Incident management", "Response", "Builds from monitor, scan and attack-log evidence"),
    ("site_insights", "Site insights and analytics", "Analytics", "Uses saved scan and monitoring history"),
    ("infrastructure", "Infrastructure intelligence", "Assessment", "Uses DNS, IP and port observations"),
    ("reports", "Reports and exports", "Analytics", "Available after scan or monitoring data exists"),
    ("investigation", "Investigation Engine", "Intelligence", "Passive public-data investigations; active modules need authorisation"),
]

def build_overview(monitor_data=None, attack_data=None, scan_active=False, scan_count=0, incident_count=0):
    monitor_data = monitor_data or {}
    attack_data = attack_data or {}
    targets = monitor_data.get("targets") or []
    attacks_enabled = bool(attack_data.get("enabled"))
    log_sources = attack_data.get("sources") or []
    detected_formats = {fmt for source in log_sources for fmt in (source.get("formats") or [])}
    observed_attacks = int(attack_data.get("last_hour") or 0)
    categories = len(attack_data.get("by_type") or [])
    values = {
        "dashboard": ("operational", "Dashboard API responding"),
        "scanner": ("active" if scan_active else ("ready" if scan_count else "ready"), "Scan running" if scan_active else f"{scan_count} saved scans"),
        "monitoring": ("active" if targets else "setup_required", f"{len(targets)} monitored website(s)" if targets else "Add a website monitor"),
        "attack_map": ("active" if attacks_enabled and targets else ("configured" if attacks_enabled else "setup_required"), f"{observed_attacks} indicators in last hour · {categories} categories" if attacks_enabled else "Configure access-log sources"),
        "log_integrations": ("active" if attacks_enabled and detected_formats else ("configured" if log_sources else "setup_required"), ", ".join(sorted(detected_formats)) if detected_formats else "Configure readable Apache/Nginx, IIS, Cloudflare Logpush or custom JSONL logs"),
        "ssl_tls": ("ready", "Certificate checks available"),
        "dns": ("ready", "DNS observations available through monitoring"),
        "threat_intel": ("ready", "Feed panel available"),
        "correlation": ("active" if incident_count else "ready", f"{incident_count} active monitor alert(s)"),
        "incidents": ("active" if incident_count else "ready", f"{incident_count} active monitor alert(s)"),
        "site_insights": ("ready" if scan_count or targets else "waiting_for_data", "Uses stored scan and monitor history"),
        "infrastructure": ("ready" if targets else "waiting_for_data", "Uses monitored DNS and IP observations"),
        "investigation": ("ready", "On demand: search, DNS, RDAP, ASN, subdomains, TLS, email, threat leads"),
        "reports": ("ready" if scan_count else "waiting_for_data", f"{scan_count} saved scan(s) available"),
    }
    modules = []
    for key, name, group, requirement in MODULES:
        status, detail = values[key]
        modules.append({"id": key, "name": name, "group": group, "status": status, "detail": detail, "requirement": requirement})
    counts = {}
    for item in modules:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    return {
        "product": "WebGuard", "platform_version": "3.5-universal-log-integrations",
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "architecture": "single Flask application · shared history database · independent feature modules",
        "summary": {"modules": len(modules), "statuses": counts, "monitored_sites": len(targets),
                    "saved_scans": int(scan_count), "active_monitor_alerts": int(incident_count),
                    "attack_indicators_last_hour": observed_attacks},
        "modules": modules,
        "data_policy": "Statuses are derived from configured services and stored/observed data. Ready does not mean a check has run; no synthetic events are generated."
    }
