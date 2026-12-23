#!/usr/bin/env python3
# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""
CyberDog WebGuard - NemesIIS (CVE-2026-142748) Detection Module
================================================================
DEFENSIVE USE ONLY. Analyses logs and host state that you own or are
explicitly authorised to assess. Contains no exploit code.

Part of WebGuard 3.19: the dashboard panel (Incidents tab) and the
/api/nemesiis/* routes in server.py call this module. It also still runs
on its own from the command line (see the CLI at the end of this file).

What it does
  logs       Heuristic analysis of IIS W3C logs for NemesIIS-style probing
  processes  Flags unexpected child processes of w3wp.exe (needs psutil)
  patches    Checks installed hotfix IDs against a list you supply (Windows)

Important limits
  * Rules are HEURISTICS built from public defender guidance (path
    anomalies, encoding tricks). Searchlight Cyber delayed its full technical
    write-up, so tune the rules once it is published.
  * A suspicious request does NOT confirm exploitation. Corroborate with
    host evidence (w3wp.exe children, new files, event logs).
  * Patching with Microsoft's 8 Dec 2026 .NET Framework update is the fix.
"""
import argparse
import csv
import json
import re
import subprocess
import sys
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone

DEFAULT_FIELDS = [
    "date", "time", "s-ip", "cs-method", "cs-uri-stem", "cs-uri-query",
    "s-port", "cs-username", "c-ip", "cs(User-Agent)", "cs(Referer)",
    "sc-status", "sc-substatus", "sc-win32-status", "time-taken",
]

# ---------------------------------------------------------------- parsing


def parse_iis_log(lines, stats=None):
    """Yield one dict per W3C log row. Honours #Fields directives."""
    stats = stats if stats is not None else {}
    fields = DEFAULT_FIELDS
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#Fields:"):
                fields = line[len("#Fields:"):].split()
            continue
        parts = line.split(" ")
        if len(parts) != len(fields):
            stats["malformed"] = stats.get("malformed", 0) + 1
            continue
        stats["rows"] = stats.get("rows", 0) + 1
        yield dict(zip(fields, parts))


def decode_passes(value, max_passes=4):
    """Return [raw, decode1, decode2, ...] stopping when nothing changes."""
    out = [value]
    for _ in range(max_passes):
        decoded = urllib.parse.unquote(out[-1])
        if decoded == out[-1]:
            break
        out.append(decoded)
    return out


# ---------------------------------------------------------------- rules


@dataclass
class Hit:
    rule: str
    weight: int
    detail: str


@dataclass
class Alert:
    timestamp: str
    client_ip: str
    method: str
    uri_stem: str
    status: str
    score: int
    severity: str
    hits: list = field(default_factory=list)
    source_file: str = ""


TRAVERSAL = re.compile(r"\.\.[/\\]")
COOKIELESS = re.compile(r"/\([SAF]\([^/]*?\)\)", re.I)
ODD_CHARS = re.compile(r"[<>\"'`{};|\x00-\x1f]")
ASP_TARGET = re.compile(r"\.(aspx|asmx|ashx|svc|axd)(/|$)", re.I)


def evaluate(rec):
    """Return a list of Hit objects for one log record."""
    stem = rec.get("cs-uri-stem", "-")
    passes = decode_passes(stem)
    final = passes[-1]
    hits = []

    if len(passes) > 2 or re.search(r"%25[0-9a-f]{2}", stem, re.I):
        hits.append(Hit("MULTI_ENCODING", 2,
                        f"path changes across {len(passes) - 1} decode passes"))
    if "?" in final and "?" not in stem:
        hits.append(Hit("ENCODED_QUERY_SEPARATOR", 3,
                        "encoded '?' appears inside the URL path"))
    if any(TRAVERSAL.search(p) for p in passes):
        hits.append(Hit("PATH_TRAVERSAL", 3,
                        "directory traversal sequence in path"))
    if COOKIELESS.search(final):
        hits.append(Hit("COOKIELESS_SESSION_SEGMENT", 1,
                        "cookieless-session style segment (legitimate "
                        "feature; only meaningful alongside other hits)"))
    if ODD_CHARS.search(final):
        hits.append(Hit("UNUSUAL_PATH_CHARACTERS", 2,
                        "quotes, brackets, separators or control chars "
                        "in decoded path"))
    if len(stem) > 1024:
        hits.append(Hit("VERY_LONG_PATH", 1, f"path length {len(stem)}"))

    if hits:  # context rules only add weight to an existing suspicion
        if ASP_TARGET.search(final):
            hits.append(Hit("ASP_NET_TARGET", 1,
                            "request targets an ASP.NET handler"))
        if rec.get("sc-status") == "500":
            hits.append(Hit("SERVER_ERROR_ON_SUSPECT", 1,
                            "HTTP 500 on suspicious request"))
    return hits


def severity_for(score):
    if score >= 6:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    return "LOW"


def bounded_lines(path, max_bytes=None, head_bytes=65536):
    """Yield the text lines of a log file. With max_bytes, only the newest
    max_bytes are read; the last #Fields directive from the file head is
    yielded first so the columns are still known. Partial lines are dropped."""
    with open(path, "rb") as fh:
        fh.seek(0, 2)
        size = fh.tell()
        if not max_bytes or size <= max_bytes:
            fh.seek(0)
            for raw in fh:
                yield raw.decode("utf-8", "replace")
            return
        fh.seek(0)
        fields = None
        for ln in fh.read(head_bytes).decode("utf-8", "replace").splitlines():
            if ln.startswith("#Fields:"):
                fields = ln
        if fields:
            yield fields + "\n"
        fh.seek(size - max_bytes)
        fh.readline()                      # drop the partial first line
        for raw in fh:
            yield raw.decode("utf-8", "replace")


def analyse(paths, threshold=3, max_bytes_per_file=None):
    """Analyse IIS W3C log files. max_bytes_per_file limits each file to its
    newest bytes (used by the dashboard so a huge log can not stall it)."""
    alerts, stats = [], {"rows": 0, "malformed": 0, "files": 0}
    for path in paths:
        stats["files"] += 1
        for rec in parse_iis_log(bounded_lines(path, max_bytes_per_file), stats):
            hits = evaluate(rec)
            score = sum(h.weight for h in hits)
            if score < threshold:
                continue
            alerts.append(Alert(
                timestamp=f"{rec.get('date', '?')}T{rec.get('time', '?')}Z",
                client_ip=rec.get("c-ip", "?"),
                method=rec.get("cs-method", "?"),
                uri_stem=rec.get("cs-uri-stem", "?"),
                status=rec.get("sc-status", "?"),
                score=score,
                severity=severity_for(score),
                hits=[asdict(h) for h in hits],
                source_file=str(path),
            ))
    return alerts, stats


# ---------------------------------------------------------------- host checks

SUSPICIOUS_CHILDREN = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe",
    "bitsadmin.exe", "whoami.exe", "net.exe", "net1.exe", "wmic.exe",
    "curl.exe", "nslookup.exe", "schtasks.exe", "sc.exe",
}
# ASP.NET dynamic compilation legitimately spawns these from w3wp.exe.
EXPECTED_CHILDREN = {"csc.exe", "vbc.exe", "cvtres.exe", "conhost.exe"}


def scan_w3wp_children():
    """Return findings, or None if psutil is not installed."""
    try:
        import psutil
    except ImportError:
        return None
    findings = []
    for proc in psutil.process_iter(["name", "pid"]):
        if (proc.info["name"] or "").lower() != "w3wp.exe":
            continue
        try:
            children = proc.children(recursive=True)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        for child in children:
            try:
                name = (child.name() or "").lower()
                if name in EXPECTED_CHILDREN:
                    continue
                sev = "HIGH" if name in SUSPICIOUS_CHILDREN else "MEDIUM"
                findings.append({
                    "severity": sev,
                    "w3wp_pid": proc.info["pid"],
                    "child_pid": child.pid,
                    "child_name": name,
                    "cmdline": " ".join(child.cmdline() or [])[:300],
                    "note": ("shell/tooling spawned by IIS worker"
                             if sev == "HIGH" else "unexpected child process"),
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    return findings


def installed_hotfixes():
    """Windows only. Returns a set of KB ids, or None if unavailable."""
    if not sys.platform.startswith("win"):
        return None
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-HotFix | Select-Object -ExpandProperty HotFixID"],
            capture_output=True, text=True, timeout=60, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return {ln.strip().upper() for ln in out.splitlines() if ln.strip()}


def patch_status(required_kbs):
    have = installed_hotfixes()
    if have is None:
        return {"status": "UNKNOWN",
                "detail": "not Windows, or hotfix list unavailable"}
    wanted = {k.upper() for k in required_kbs}
    present = sorted(wanted & have)
    if present:
        return {"status": "PATCH_PRESENT", "matched": present}
    return {"status": "NOT_FOUND",
            "detail": "none of the supplied KBs are installed; confirm the "
                      "correct KB for this OS/.NET version in Microsoft's "
                      "Security Update Guide (.NET cumulative updates may "
                      "not appear in Get-HotFix)"}


# ---------------------------------------------------------------- output


def write_jsonl(alerts, path):
    with open(path, "w", encoding="utf-8") as fh:
        for a in alerts:
            fh.write(json.dumps(asdict(a)) + "\n")


def write_csv(alerts, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["timestamp", "client_ip", "method", "uri_stem",
                    "status", "score", "severity", "rules"])
        for a in alerts:
            w.writerow([a.timestamp, a.client_ip, a.method, a.uri_stem,
                        a.status, a.score, a.severity,
                        ";".join(h["rule"] for h in a.hits)])


def report_text(alerts, stats):
    """Markdown report as a string (the dashboard download uses this)."""
    by_sev = Counter(a.severity for a in alerts)
    by_ip = defaultdict(list)
    for a in alerts:
        by_ip[a.client_ip].append(a)
    top = sorted(by_ip.items(), key=lambda kv: -len(kv[1]))[:10]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# NemesIIS (CVE-2026-142748) Detection Report",
        f"_Generated {now} by CyberDog WebGuard NemesIIS module_", "",
        "## Summary",
        f"- Files analysed: {stats['files']}  |  Rows: {stats['rows']}"
        f"  |  Malformed rows skipped: {stats['malformed']}",
        f"- Alerts: {len(alerts)} (HIGH {by_sev['HIGH']}, "
        f"MEDIUM {by_sev['MEDIUM']}, LOW {by_sev['LOW']})", "",
        "## Top client IPs",
        "| Client IP | Alerts | Max score |", "|---|---|---|",
    ]
    for ip, items in top:
        lines.append(f"| {ip} | {len(items)} | {max(i.score for i in items)} |")
    lines += ["", "## Alerts (first 50)",
              "| Time | Client | Status | Score | Rules |", "|---|---|---|---|---|"]
    for a in alerts[:50]:
        rules = ", ".join(h["rule"] for h in a.hits)
        lines.append(f"| {a.timestamp} | {a.client_ip} | {a.status} | "
                     f"{a.score} ({a.severity}) | {rules} |")
    lines += [
        "", "## Caveats",
        "- Heuristic detections: a match shows suspicious input, not "
        "confirmed exploitation.",
        "- Corroborate with w3wp.exe child processes, new files in web "
        "roots and Windows event logs.",
        "- Remediation: install Microsoft's 8 Dec 2026 .NET Framework "
        "update and restart; rotate ASP.NET machine keys if compromise "
        "cannot be excluded.",
    ]
    return "\n".join(lines) + "\n"


def write_report(alerts, stats, path):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(report_text(alerts, stats))


# ---------------------------------------------------------------- CLI


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_logs = sub.add_parser("logs", help="analyse IIS W3C logs")
    p_logs.add_argument("paths", nargs="+")
    p_logs.add_argument("--threshold", type=int, default=3)
    p_logs.add_argument("--jsonl")
    p_logs.add_argument("--csv")
    p_logs.add_argument("--report")

    sub.add_parser("processes", help="check w3wp.exe child processes")

    p_patch = sub.add_parser("patches", help="check hotfix IDs (Windows)")
    p_patch.add_argument("--kb", nargs="+", required=True)

    args = ap.parse_args(argv)

    if args.cmd == "logs":
        alerts, stats = analyse(args.paths, args.threshold)
        print(f"{stats['rows']} rows, {len(alerts)} alerts "
              f"({stats['malformed']} malformed skipped)")
        for a in alerts[:20]:
            print(f"[{a.severity}] {a.timestamp} {a.client_ip} "
                  f"{a.method} {a.uri_stem[:80]} score={a.score}")
        if args.jsonl:
            write_jsonl(alerts, args.jsonl)
        if args.csv:
            write_csv(alerts, args.csv)
        if args.report:
            write_report(alerts, stats, args.report)
        return 1 if any(a.severity == "HIGH" for a in alerts) else 0

    if args.cmd == "processes":
        res = scan_w3wp_children()
        if res is None:
            print("psutil not installed: pip install psutil")
            return 2
        print(json.dumps(res, indent=2) if res else "No unexpected w3wp.exe children")
        return 1 if any(r["severity"] == "HIGH" for r in res) else 0

    if args.cmd == "patches":
        print(json.dumps(patch_status(args.kb), indent=2))
        return 0


if __name__ == "__main__":
    sys.exit(main())
