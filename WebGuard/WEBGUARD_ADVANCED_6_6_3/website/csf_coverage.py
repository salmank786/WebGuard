# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""NIST CSF 2.0 coverage (3.22): which Cybersecurity Framework functions WebGuard's own features support.

This is WebGuard's self-description, NOT an assessment of your organisation and NOT a compliance statement: the CSF also needs
policies, people and processes that no tool provides. Each of the 22 CSF 2.0 categories is rated against what WebGuard really does:

  supported - WebGuard performs the activity for the websites it watches
  partial   - WebGuard helps, but a person or another tool must do the rest, or it covers only part of the scope
  none      - outside what WebGuard does

Every rating lists the real features behind it (a source module that must exist, and the dashboard panel that shows it). Tests check
that the 22 official category ids are all present, that every referenced module file and dashboard panel exists, and that a
"supported" or "partial" rating always names at least one feature, so the picture can not drift away from the code.
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent

FUNCTIONS = [('GV', 'Govern'), ('ID', 'Identify'), ('PR', 'Protect'), ('DE', 'Detect'), ('RS', 'Respond'), ('RC', 'Recover')]
WEIGHT = {'supported': 1.0, 'partial': 0.5, 'none': 0.0}
# bar label by share of the function's categories (supported = 1, partial = 0.5)
BANDS = [(0.75, 'Strong'), (0.5, 'Good'), (0.2, 'Partial'), (0.0, 'Gap')]


def F(label, module, panel, tab):
    return {'label': label, 'module': module, 'panel': panel, 'tab': tab}


S, P, N = 'supported', 'partial', 'none'
CATEGORIES = [
    # ---- Govern
    ('GV.OC', 'Organizational Context', N, [], 'Mission, stakeholders and legal duties are set by your organisation.'),
    ('GV.RM', 'Risk Management Strategy', N, [], 'Risk appetite and strategy are decisions for people, not a monitoring tool.'),
    ('GV.RR', 'Roles, Responsibilities, and Authorities', N, [], 'WebGuard does not define roles for your organisation.'),
    ('GV.PO', 'Policy', N, [], 'Policies are written and approved by your organisation.'),
    ('GV.OV', 'Oversight', P, [F('Audit log of actions (adds, scans, exports, status changes)', 'audit_log.py', 'investigationPanel', 'Investigate'),
                                F('Report view: a printable summary for review', None, 'wgAttention', 'Overview'),
                                F('CSF action plan: owners, proof and review dates you record', None, 'gtiCsfPlan', 'Threat Intel')],
     'Records what was done and summarises it, but does not review results against strategy.'),
    ('GV.SC', 'Cybersecurity Supply Chain Risk Management', P, [F('Third-party scripts and services found on scanned pages', 'third_party.py', 'scannerPanel', 'Scanner')],
     'Shows third-party dependencies of your sites; supplier risk decisions are yours.'),
    # ---- Identify
    ('ID.AM', 'Asset Management', P, [F('Monitored sites list', 'monitor.py', 'monitorPanel', 'Sites'),
                                      F('Scanned pages and orphan pages', 'orphan_steps.py', 'scannerPanel', 'Scanner'),
                                      F('Certificate inventory', 'cert_intel.py', 'certificatePanel', 'Sites'),
                                      F('Server fingerprint (IIS / ASP.NET exposure)', 'nemesiis_exposure.py', 'nemesiisPanel', 'Incidents')],
     'Inventories websites, pages and certificates only, not hardware, software or data.'),
    ('ID.RA', 'Risk Assessment', S, [F('Scanner findings and security header checks', 'risk.py', 'scannerPanel', 'Scanner'),
                                     F('Site health grade and what to fix first', 'health_grade.py', 'insightsPanel', 'Sites'),
                                     F('Email authentication checks (SPF, DKIM, DMARC)', 'email_auth.py', 'insightsPanel', 'Sites'),
                                     F('Threat feed correlation with observed sources', 'threat_correlation.py', 'correlationPanel', 'Threat Intel'),
                                     F('IIS / .NET exposure check', 'nemesiis_exposure.py', 'nemesiisPanel', 'Incidents')],
     'Identifies and scores weaknesses and threats for the websites it watches.'),
    ('ID.IM', 'Improvement', P, [F('Scan comparison over time', 'scan_diff.py', 'cmpPanel', 'Sites'),
                                 F('Health grade history', 'health_grade.py', 'insightsPanel', 'Sites'),
                                 F('Incident handling times', 'incident_workflow.py', 'incidentQueuePanel', 'Incidents')],
     'Shows trends and handling times; improvement actions are up to you.'),
    # ---- Protect
    ('PR.AA', 'Identity Management, Authentication, and Access Control', N, [], 'WebGuard does not manage identities or access for your sites.'),
    ('PR.AT', 'Awareness and Training', N, [], 'No training content.'),
    ('PR.DS', 'Data Security', P, [F('TLS certificate and expiry checks', 'cert_intel.py', 'certificatePanel', 'Sites'),
                                   F('HSTS and other header checks', 'health_grade.py', 'insightsPanel', 'Sites')],
     'Checks protections for data in transit; it does not encrypt or classify data.'),
    ('PR.PS', 'Platform Security', P, [F('Security header checks and a fix generator for your server', 'header_fix.py', 'headerFixPanel', 'Sites'),
                                       F('IIS / .NET patch exposure', 'nemesiis_exposure.py', 'nemesiisPanel', 'Incidents'),
                                       F('Block list export for your own firewall or server', 'blocklist.py', 'blockListPanel', 'Incidents')],
     'Finds platform hardening gaps and prepares the settings; you apply them.'),
    ('PR.IR', 'Technology Infrastructure Resilience', N, [], 'WebGuard does not provide resilience for your infrastructure.'),
    # ---- Detect
    ('DE.CM', 'Continuous Monitoring', S, [F('Live website monitors (uptime, certificates, headers)', 'monitor.py', 'monitorPanel', 'Sites'),
                                           F('Access-log watcher', 'attack_logs.py', 'atkPanel', 'Live Attacks'),
                                           F('Public threat feeds', 'threat_intel.py', 'threatIntelPanel', 'Threat Intel'),
                                           F('Change Watch: what changed between saved scans', 'scan_diff.py', 'changeWatchPanel', 'Change Watch')],
     'Watches sites, logs and feeds continuously.'),
    ('DE.AE', 'Adverse Event Analysis', S, [F('Attack-like request classification and pulse', 'attack_insights.py', 'atkPanel', 'Live Attacks'),
                                            F('Campaign grouping of related attacks', 'campaigns.py', 'atkPanel', 'Live Attacks'),
                                            F('Anomaly detection', 'anomaly.py', 'atkPanel', 'Live Attacks'),
                                            F('NemesIIS log heuristics', 'nemesiis_detector.py', 'nemesiisPanel', 'Incidents'),
                                            F('Threat Intelligence Engine: confirmed or suspicious indicators in your logs and scans', 'ti_engine.py', 'threatEnginePanel', 'Threat Engine')],
     'Analyses events to separate noise from attack-like activity.'),
    # ---- Respond
    ('RS.MA', 'Incident Management', S, [F('Incident queue with triage score, assign and resolve', 'incident_queue.py', 'incidentQueuePanel', 'Incidents'),
                                         F('Incident status workflow and metrics', 'incident_workflow.py', 'incidentQueuePanel', 'Incidents')],
     'Ranks, assigns and tracks incidents to closure.'),
    ('RS.AN', 'Incident Analysis', P, [F('Investigation of a domain, IP or URL', 'research.py', 'investigationPanel', 'Investigate'),
                                       F('Explainable security analyst', 'security_analyst.py', 'analystPanel', 'Investigate'),
                                       F('Attacker profiles from log evidence', 'attacker_profile.py', 'atkPanel', 'Live Attacks')],
     'Gathers and explains evidence; it does not preserve forensic copies or find root cause for you.'),
    ('RS.CO', 'Incident Response Reporting and Communication', P, [F('Handover note for an incident', 'incident_queue.py', 'incidentQueuePanel', 'Incidents'),
                                                                   F('NemesIIS Markdown report', 'nemesiis_detector.py', 'nemesiisPanel', 'Incidents')],
     'Produces notes and reports; it does not notify people or authorities.'),
    ('RS.MI', 'Incident Mitigation', P, [F('Block list (marking and export)', 'blocklist.py', 'blockListPanel', 'Incidents'),
                                         F('Fix guidance and a header fix generator', 'header_fix.py', 'headerFixPanel', 'Sites')],
     'Prepares mitigations for you to apply. WebGuard itself blocks and changes nothing.'),
    # ---- Recover
    ('RC.RP', 'Incident Recovery Plan Execution', P, [F('Backup and restore of WebGuard\'s own data', 'housekeeping.py', 'insightsPanel', 'Sites')],
     'Covers WebGuard\'s own records only, not the recovery of your websites.'),
    ('RC.CO', 'Incident Recovery Communication', N, [], 'No recovery communication features.'),
]


def band(share):
    for floor, label in BANDS:
        if share >= floor:
            return label
    return 'Gap'


def build(base_dir=None):
    """The coverage picture, ready for JSON. Features whose module file is missing are marked available=False."""
    base = Path(base_dir) if base_dir else HERE
    functions = []
    for fid, fname in FUNCTIONS:
        cats = []
        for cid, cname, status, feats, note in CATEGORIES:
            if cid.split('.')[0] != fid:
                continue
            cats.append({'id': cid, 'name': cname, 'status': status, 'note': note,
                         'features': [{**f, 'available': (f['module'] is None) or (base / f['module']).is_file()} for f in feats]})
        if not cats:
            continue
        score = sum(WEIGHT[c['status']] for c in cats)
        share = score / len(cats)
        counts = {k: sum(1 for c in cats if c['status'] == k) for k in WEIGHT}
        names = []
        for c in cats:
            if c['status'] != 'none':
                for f in c['features'][:1]:
                    if f['label'] not in names:
                        names.append(f['label'])
        functions.append({'id': fid, 'name': fname, 'label': band(share), 'percent': round(share * 100), 'counts': counts, 'total': len(cats),
                          'summary': '; '.join(names[:3]) if names else 'Nothing in WebGuard maps here.', 'categories': cats})
    return {'framework': 'NIST CSF 2.0', 'functions': functions,
            'disclaimer': ('This maps WebGuard\'s own features to the 22 CSF 2.0 categories. It is not an assessment of your organisation and not '
                           'a compliance statement: the CSF also depends on your policies, people and processes.'),
            'legend': {'supported': 'WebGuard performs this for the websites it watches',
                       'partial': 'WebGuard helps; a person or another tool does the rest, or only part of the scope is covered',
                       'none': 'outside what WebGuard does'}}


def markdown(data):
    """A table you can paste into a report."""
    lines = ['# NIST CSF 2.0 coverage of WebGuard', '', f'> {data["disclaimer"]}', '', '| Function | Rating | Supported | Partial | Not covered |', '|---|---|---|---|---|']
    for f in data['functions']:
        c = f['counts']
        lines.append(f'| {f["name"]} ({f["id"]}) | {f["label"]} | {c["supported"]} | {c["partial"]} | {c["none"]} |')
    lines += ['', '## Categories', '', '| Category | Status | What supports it |', '|---|---|---|']
    for f in data['functions']:
        for c in f['categories']:
            feats = '; '.join(x['label'] for x in c['features']) or c['note']
            lines.append(f'| {c["id"]} {c["name"]} | {c["status"]} | {feats.replace("|", "/")} |')
    return '\n'.join(lines) + '\n'
