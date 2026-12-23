# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""WebGuard Investigation Engine: core types, target validation, shared context and runner.

Design rules
------------
* Modules are independent, pure-ish functions ``run(target, ctx) -> dict`` registered with ``@module``.
* All network access goes through ``Context`` (DNS-over-HTTPS, HTTP, TLS, geolocation, feeds), so every
  module is testable with fakes and no module opens its own sockets.
* *Passive* modules only query third-party public data (DoH resolver, RDAP, CT logs, Internet Archive).
  *Active* modules contact the target itself and run only when the caller confirms authorisation.
* A failed lookup is reported as an error / partial result, never as "nothing found".
* Findings are leads for a human analyst, not verdicts.
"""
import ipaddress
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import urlsplit

import requests

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
UA = "WebGuard-Investigation/1.0 (authorised passive research)"
DOH_URL = "https://cloudflare-dns.com/dns-query"
TYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
              "DS": 43, "DNSKEY": 48, "CAA": 257}
LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
BLOCKED_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home", ".corp", ".invalid", ".test", ".example")


def utc(ts=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if ts is None else ts))


class TargetError(ValueError):
    """The submitted investigation target is not an acceptable public domain or IP address."""


@dataclass(frozen=True)
class Target:
    raw: str
    kind: str          # "domain" | "ip"
    value: str         # normalised hostname (IDNA, lowercase) or IP text

    def to_dict(self):
        return {"input": self.raw, "kind": self.kind, "value": self.value}


def parse_target(raw):
    """Accept a URL, hostname or IP. Reject credentials, private/reserved IPs and non-public names."""
    text = str(raw or "").strip()
    if not text or len(text) > 300:
        raise TargetError("Enter a domain name, URL or public IP address.")
    try:
        parts = urlsplit(text if "//" in text else "//" + text)
        if parts.username or parts.password:
            raise TargetError("Embedded credentials are not allowed.")
        host = (parts.hostname or "").strip(".").lower()
    except ValueError:
        raise TargetError("That value could not be parsed as a host.")
    if not host:
        raise TargetError("No hostname found in the input.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            raise TargetError("Private, loopback, link-local and reserved IP addresses are not investigated.")
        return Target(text, "ip", str(ip))
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise TargetError("The domain name is not valid.")
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(LABEL_RE.match(l) for l in labels):
        raise TargetError("Enter a fully qualified domain name such as example.org.")
    if host.endswith(BLOCKED_SUFFIXES) or labels[-1].isdigit():
        raise TargetError("Reserved or internal-only names are not investigated.")
    return Target(text, "domain", host)


# ------------------------------------------------------------------ network context
class DNSLookupFailed(Exception):
    """The resolver could not be queried (transport problem), as opposed to a name that does not exist."""


def doh_query(name, rtype, dnssec=False, checking_disabled=False, session=None, timeout=8):
    """One DNS-over-HTTPS JSON query. Returns {status, ad, answers:[{name,type,ttl,data}]}. Raises DNSLookupFailed."""
    params = {"name": name, "type": rtype}
    if dnssec:
        params["do"] = "1"
    if checking_disabled:
        params["cd"] = "1"
    try:
        r = (session or requests).get(DOH_URL, params=params, headers={"accept": "application/dns-json", "User-Agent": UA},
                                      timeout=timeout)
        r.raise_for_status()
        data = r.json()
    except (requests.RequestException, ValueError) as exc:
        raise DNSLookupFailed(str(exc)[:160])
    answers = [{"name": str(a.get("name", "")).rstrip(".").lower(), "type": a.get("type"), "ttl": a.get("TTL"),
                "data": str(a.get("data", ""))} for a in data.get("Answer") or []]
    return {"status": data.get("Status"), "ad": bool(data.get("AD")), "answers": answers}


def guarded_get(url, guard=None, timeout=10, max_bytes=400_000, max_redirects=3, headers=None, session=None):
    """GET with manual, validated redirects and a body cap. Returns dict; raises requests.RequestException / ValueError."""
    hdrs = {"User-Agent": UA}
    hdrs.update(headers or {})
    for _ in range(max_redirects + 1):
        if guard:
            guard(url)
        with (session or requests).get(url, timeout=timeout, allow_redirects=False, stream=True, headers=hdrs) as r:
            if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
                nxt = requests.compat.urljoin(url, r.headers["Location"])
                if urlsplit(nxt).scheme not in ("http", "https"):
                    raise ValueError("Redirect to a non-HTTP scheme was refused.")
                url = nxt
                continue
            body = b""
            for chunk in r.iter_content(8192):
                body += chunk
                if len(body) >= max_bytes:
                    break
            return {"url": url, "status": r.status_code, "headers": {k.lower(): v for k, v in r.headers.items()},
                    "text": body.decode(r.encoding or "utf-8", "replace")}
    raise ValueError("Too many redirects.")


class Context:
    """Everything a module may touch. Every callable is injectable for tests."""

    def __init__(self, doh=None, http_get=None, guard=None, tls_analyze=None, geo=None, feodo=None,
                 attack_sources=None, monitor_site=None, search_provider=None, now=time.time):
        self.guard = guard                      # raises ValueError when a host is not a public target
        self._doh = doh or doh_query
        self.http_get = http_get or (lambda url, **kw: guarded_get(url, guard=self.guard, **kw))
        self.tls_analyze = tls_analyze
        self.geo = geo                          # ip -> dict (shared cache with the Live Attack Monitor)
        self.feodo = feodo                      # () -> list[indicator dict]
        self.attack_sources = attack_sources    # () -> list[event dict] (read-only view of observed events)
        self.monitor_site = monitor_site        # host -> dict | None (read-only view of monitored targets)
        self.search_provider = search_provider  # optional: query -> [{title,url,snippet}]
        self.now = now
        self.results = {}
        self._cache, self._lock = {}, threading.Lock()

    # DNS helpers are cached for the life of one investigation so modules never repeat a query.
    def dns(self, name, rtype, dnssec=False, cd=False):
        key = (name.lower().rstrip("."), rtype, dnssec, cd)
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        res = self._doh(key[0], rtype, dnssec=dnssec, checking_disabled=cd)
        with self._lock:
            self._cache[key] = res
        return res

    def records(self, name, rtype):
        """Answer data of the requested type only (CNAME chain entries are dropped). Raises DNSLookupFailed."""
        code = TYPE_CODES[rtype]
        return [a["data"] for a in self.dns(name, rtype)["answers"] if a["type"] == code]

    def ips(self, host):
        """Sorted unique A/AAAA addresses; [] when none or when the resolver failed."""
        found = set()
        for t in ("A", "AAAA"):
            try:
                found.update(self.records(host, t))
            except DNSLookupFailed:
                pass
        out = []
        for v in found:
            try:
                out.append(str(ipaddress.ip_address(v)))
            except ValueError:
                pass
        return sorted(out)

    def target_ips(self, target):
        return [target.value] if target.kind == "ip" else self.ips(target.value)


# ------------------------------------------------------------------ module registry and results
@dataclass
class ModuleSpec:
    id: str
    priority: int
    title: str
    description: str
    active: bool          # True = contacts the investigated host itself (needs authorisation)
    kinds: tuple          # target kinds supported
    fn: object


REGISTRY = {}


def module(id, priority, title, description, active=False, kinds=("domain", "ip")):
    def deco(fn):
        REGISTRY[id] = ModuleSpec(id, priority, title, description, active, tuple(kinds), fn)
        return fn
    return deco


def finding(severity, title, detail, **evidence):
    if severity not in SEV_RANK:
        raise ValueError(severity)
    f = {"severity": severity, "title": title, "detail": detail}
    if evidence:
        f["evidence"] = evidence
    return f


def new_result(spec, status="ok"):
    return {"module": spec.id, "title": spec.title, "priority": spec.priority, "active": spec.active,
            "status": status, "summary": "", "data": {}, "findings": [], "sources": [], "errors": [],
            "started_utc": utc(), "duration_ms": 0}


def list_modules():
    return [{"id": s.id, "priority": s.priority, "title": s.title, "description": s.description,
             "active": s.active, "kinds": list(s.kinds)} for s in sorted(REGISTRY.values(), key=lambda s: s.priority)]


def run_module(spec, target, ctx, authorized):
    res = new_result(spec)
    started = time.perf_counter()
    if target.kind not in spec.kinds:
        res.update(status="skipped", summary=f"Not applicable to a {target.kind} target.")
    elif spec.active and not authorized:
        res.update(status="skipped", summary="Contacts the target directly; confirm authorisation to run this module.")
    else:
        try:
            out = spec.fn(target, ctx) or {}
            res.update({k: v for k, v in out.items() if k in ("status", "summary", "data", "findings", "sources", "errors")})
            if res["errors"] and res["status"] == "ok":
                res["status"] = "partial"
            res["findings"].sort(key=lambda f: -SEV_RANK[f["severity"]])
        except Exception as exc:                       # one broken module must never fail the investigation
            res.update(status="error", summary="Module failed.", errors=[f"{type(exc).__name__}: {str(exc)[:200]}"])
    res["duration_ms"] = round((time.perf_counter() - started) * 1000)
    res["finished_utc"] = utc()
    return res


def summarise(results):
    counts = {k: 0 for k in SEV_RANK}
    for r in results:
        for f in r["findings"]:
            counts[f["severity"]] += 1
    top = max((k for k, v in counts.items() if v), key=lambda k: SEV_RANK[k], default=None)
    return {"findings": sum(counts.values()), "by_severity": counts, "highest_severity": top,
            "modules_run": sum(1 for r in results if r["status"] in ("ok", "partial")),
            "modules_skipped": sum(1 for r in results if r["status"] == "skipped"),
            "modules_failed": sum(1 for r in results if r["status"] == "error")}


def investigate(target, ctx, module_ids=None, authorized=False, workers=4):
    """Run the selected modules (default: all) concurrently; results are returned in priority order."""
    specs = [s for s in sorted(REGISTRY.values(), key=lambda s: s.priority)
             if (module_ids is None or s.id in module_ids) and s.id != "reports"]
    started = utc()

    def one(spec):
        res = run_module(spec, target, ctx, authorized)
        ctx.results[spec.id] = res
        return res
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(one, specs))
    return {"target": target.to_dict(), "started_utc": started, "finished_utc": utc(),
            "authorized": bool(authorized), "results": results, "summary": summarise(results)}
