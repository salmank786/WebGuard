# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""10. Investigation reports: JSON, Markdown and a self-contained HTML document built from a stored case.

Reports contain only what the modules recorded. Every value is HTML-escaped; the HTML has no scripts or external assets.
"""
import html
import json

from .core import SEV_RANK, module

LIMITS = ("Findings are investigation leads, not verdicts. Passive sources (public DNS resolver, RDAP, certificate transparency, Internet Archive) "
          "can be incomplete or rate-limited, and a lookup that failed is reported as a failure, not as 'nothing found'. IP geolocation is approximate "
          "and may describe a CDN edge. Only investigate systems you own or are authorised to assess.")


@module("reports", 10, "Investigation Reports", "Export a stored case as JSON, Markdown or standalone HTML.")
def _registered(target, ctx):      # reports are generated from stored cases, not run against a target
    return {"status": "skipped", "summary": "Generated on demand from a saved case."}


def _ordered(case):
    return sorted(case["results"], key=lambda r: r["priority"])


def _all_findings(case):
    rows = [(f, r["title"]) for r in case["results"] for f in r["findings"]]
    return sorted(rows, key=lambda x: -SEV_RANK[x[0]["severity"]])


def _scalar(v):
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, default=str)[:400]
    return str(v)


def to_json(case):
    return json.dumps(case, indent=2, ensure_ascii=False, default=str)


def to_markdown(case):
    t, s = case["target"], case["summary"]
    out = [f"# WebGuard investigation: {t['value']}", "",
           f"- Case: `{case.get('case_id', 'unsaved')}`", f"- Target type: {t['kind']}", f"- Started: {case['started_utc']}  Finished: {case['finished_utc']}",
           f"- Active modules authorised: {'yes' if case['authorized'] else 'no'}", "",
           "## Summary", "",
           f"{s['findings']} finding(s); highest severity: {s['highest_severity'] or 'none'}. "
           f"{s['modules_run']} module(s) ran, {s['modules_skipped']} skipped, {s['modules_failed']} failed.", ""]
    out += ["| Severity | Count |", "|---|---|"] + [f"| {k} | {v} |" for k, v in sorted(s["by_severity"].items(), key=lambda kv: -SEV_RANK[kv[0]]) if v] + [""]
    top = _all_findings(case)[:10]
    if top:
        out += ["## Key findings", ""] + [f"- **{f['severity'].upper()}** ({m}): {f['title']}. {f['detail']}" for f, m in top] + [""]
    for r in _ordered(case):
        out += [f"## {r['priority']}. {r['title']}", "", f"Status: {r['status']}. {r['summary']}", ""]
        for f in r["findings"]:
            out.append(f"- **{f['severity'].upper()}**: {f['title']}. {f['detail']}")
        if r["findings"]:
            out.append("")
        for e in r["errors"]:
            out.append(f"- Note: {e}")
        if r["errors"]:
            out.append("")
        if r["sources"]:
            out += ["Sources: " + "; ".join(r["sources"]), ""]
    out += ["## Limitations", "", LIMITS, ""]
    return "\n".join(out)


def to_html(case):
    e = lambda v: html.escape(str(v), quote=True)
    t, s = case["target"], case["summary"]
    parts = ["<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>",
             f"<title>WebGuard investigation: {e(t['value'])}</title><style>",
             "body{font:15px/1.55 system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#1a2230}"
             "h1{font-size:1.5rem}h2{font-size:1.15rem;margin-top:2rem;border-bottom:1px solid #d5dbe5;padding-bottom:.25rem}"
             ".sev{display:inline-block;min-width:4.5rem;text-align:center;border-radius:4px;padding:0 .4rem;font-size:.75rem;font-weight:700;color:#fff}"
             ".critical{background:#8b1a1a}.high{background:#c0392b}.medium{background:#c77d0a}.low{background:#2f7f8f}.info{background:#5b6b82}"
             "li{margin:.3rem 0}.muted{color:#5b6b82;font-size:.9rem}table{border-collapse:collapse}td,th{border:1px solid #d5dbe5;padding:.25rem .6rem;text-align:left}"
             "</style></head><body>",
             f"<h1>WebGuard investigation: {e(t['value'])}</h1>",
             f"<p class='muted'>Case {e(case.get('case_id', 'unsaved'))} · {e(t['kind'])} · {e(case['started_utc'])} to {e(case['finished_utc'])} · active modules authorised: {'yes' if case['authorized'] else 'no'}</p>",
             f"<h2>Summary</h2><p>{s['findings']} finding(s); highest severity: {e(s['highest_severity'] or 'none')}. {s['modules_run']} module(s) ran, {s['modules_skipped']} skipped, {s['modules_failed']} failed.</p>",
             "<table><tr><th>Severity</th><th>Count</th></tr>"]
    parts += [f"<tr><td>{e(k)}</td><td>{v}</td></tr>" for k, v in sorted(s["by_severity"].items(), key=lambda kv: -SEV_RANK[kv[0]]) if v]
    parts.append("</table>")
    for r in _ordered(case):
        parts.append(f"<h2>{r['priority']}. {e(r['title'])}</h2><p class='muted'>Status: {e(r['status'])}. {e(r['summary'])}</p><ul>")
        for f in r["findings"]:
            parts.append(f"<li><span class='sev {e(f['severity'])}'>{e(f['severity'].upper())}</span> <strong>{e(f['title'])}</strong>. {e(f['detail'])}</li>")
        parts += [f"<li class='muted'>Note: {e(x)}</li>" for x in r["errors"]]
        parts.append("</ul>")
        if r["sources"]:
            parts.append(f"<p class='muted'>Sources: {e('; '.join(r['sources']))}</p>")
    parts.append(f"<h2>Limitations</h2><p>{e(LIMITS)}</p></body></html>")
    return "".join(parts)


FORMATS = {"json": (to_json, "application/json"), "md": (to_markdown, "text/markdown; charset=utf-8"), "html": (to_html, "text/html; charset=utf-8")}
