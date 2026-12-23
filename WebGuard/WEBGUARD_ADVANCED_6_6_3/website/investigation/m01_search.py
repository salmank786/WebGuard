# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""1. Search Engine Investigation: what search engines and web archives can learn about a domain.

No search engine is scraped (that breaches their terms). Evidence comes from:
  * robots.txt, sitemaps and indexing directives on the site itself (active: contacts the target),
  * the Internet Archive CDX index (passive, third party),
  * a pack of manual "exposure queries" for the analyst, and
  * an optional, pluggable search API provider (``ctx.search_provider``) that is off unless configured.
"""
import re
from urllib.parse import quote_plus, urlsplit
from xml.etree import ElementTree

import requests

from .core import finding, module, UA

SENSITIVE_PATH = re.compile(r"(admin|backup|bak|private|secret|internal|staging|dev|test|config|conf|\.git|\.svn|\.env|db|sql|dump|"
                            r"phpmyadmin|wp-admin|login|upload|logs?|old|archive|tmp|cgi-bin|api|swagger|console)", re.I)
RISKY_ARCHIVE_EXT = (".sql", ".bak", ".env", ".zip", ".tar", ".gz", ".log", ".old", ".swp", ".config", ".ini", ".pem", ".key", ".db", ".sqlite")
CDX_URL = "https://web.archive.org/cdx/search/cdx"

EXPOSURE_QUERIES = [
    ("Indexed pages overview", "site:{d}"),
    ("Documents", "site:{d} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx)"),
    ("Backups and database dumps", "site:{d} (filetype:sql OR filetype:bak OR filetype:zip OR filetype:tar OR filetype:gz)"),
    ("Config and log files", "site:{d} (filetype:env OR filetype:log OR filetype:ini OR filetype:conf)"),
    ("Admin and login surfaces", "site:{d} (inurl:admin OR inurl:login OR inurl:dashboard OR inurl:console)"),
    ("Directory listings", 'site:{d} intitle:"index of"'),
    ("Error and debug output", 'site:{d} ("stack trace" OR "SQL syntax" OR "Fatal error" OR "Traceback")'),
    ("Staging and test hosts", "site:{d} (inurl:staging OR inurl:test OR inurl:dev)"),
    ("Mentions elsewhere", '"{d}" -site:{d}'),
]
ENGINES = (("Google", "https://www.google.com/search?q="), ("Bing", "https://www.bing.com/search?q="),
           ("DuckDuckGo", "https://duckduckgo.com/?q="))


def parse_robots(text):
    disallow, allow, sitemaps = [], [], []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, val = (p.strip() for p in line.split(":", 1))
        key = key.lower()
        if key == "disallow" and val:
            disallow.append(val)
        elif key == "allow" and val:
            allow.append(val)
        elif key == "sitemap" and val:
            sitemaps.append(val)
    return {"disallow": disallow, "allow": allow, "sitemaps": sitemaps}


def parse_sitemap(xml_text, limit=5000):
    """Return (urls, child_sitemaps). Tolerates namespaces; refuses DOCTYPE/ENTITY (XML bombs)."""
    if "<!DOCTYPE" in xml_text[:2000].upper() or "<!ENTITY" in xml_text.upper():
        return [], []
    try:
        root = ElementTree.fromstring(xml_text)
    except ElementTree.ParseError:
        return [], []
    urls, kids = [], []
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag == "loc" and el.text:
            (kids if root.tag.rsplit("}", 1)[-1] == "sitemapindex" else urls).append(el.text.strip())
            if len(urls) >= limit:
                break
    return urls, kids


def archive_summary(rows):
    """rows: CDX JSON rows [[timestamp, original], ...] (header row optional)."""
    seen, risky = {}, []
    for row in rows:
        if len(row) < 2 or not str(row[0]).isdigit():
            continue
        ts, url = str(row[0]), str(row[1])
        seen[url] = max(ts, seen.get(url, ""))
        path = urlsplit(url).path.lower()
        if path.endswith(RISKY_ARCHIVE_EXT) and url not in risky:
            risky.append(url)
    stamps = sorted(seen.values())
    return {"unique_urls": len(seen), "first_seen": stamps[0] if stamps else None, "last_seen": stamps[-1] if stamps else None,
            "risky_urls": risky[:25]}


def exposure_pack(domain):
    pack = []
    for label, tpl in EXPOSURE_QUERIES:
        q = tpl.format(d=domain)
        pack.append({"label": label, "query": q, "links": {name: base + quote_plus(q) for name, base in ENGINES}})
    return pack


def _sensitive(paths):
    return sorted({p for p in paths if SENSITIVE_PATH.search(p)})[:30]


@module("search", 1, "Search Engine Investigation",
        "robots.txt, sitemaps, indexing directives, Internet Archive history and an exposure-query pack. "
        "Search engines themselves are not scraped.", active=True, kinds=("domain",))
def run(target, ctx):
    host, findings, errors, sources = target.value, [], [], []
    data = {"host": host}
    base = f"https://{host}"

    # --- robots.txt (active)
    robots = None
    try:
        r = ctx.http_get(base + "/robots.txt")
        data["robots_status"] = r["status"]
        if r["status"] == 200 and "html" not in r["headers"].get("content-type", "") .lower():
            robots = parse_robots(r["text"])
            data["robots"] = {"disallow_count": len(robots["disallow"]), "sitemaps": robots["sitemaps"][:10],
                              "sensitive_disallows": _sensitive(robots["disallow"])}
            sources.append(base + "/robots.txt")
            if "/" in robots["disallow"]:
                findings.append(finding("info", "Site asks all crawlers to stay out", "robots.txt contains 'Disallow: /'. The site will not be well indexed; confirm this is intended."))
            if data["robots"]["sensitive_disallows"]:
                findings.append(finding("low", "robots.txt advertises sensitive-looking paths",
                                        "Disallow rules name paths attackers also read. robots.txt is a request to crawlers, not access control.",
                                        paths=data["robots"]["sensitive_disallows"][:10]))
        elif r["status"] == 404:
            findings.append(finding("info", "No robots.txt", "The site publishes no crawler guidance."))
    except (requests.RequestException, ValueError) as exc:
        errors.append(f"robots.txt: {str(exc)[:140]}")

    # --- sitemaps (active, bounded: 3 files, one level of index)
    queue = list((robots or {}).get("sitemaps") or [])[:3] or [base + "/sitemap.xml"]
    urls, fetched = [], 0
    while queue and fetched < 3:
        sm = queue.pop(0)
        if urlsplit(sm).hostname != host:
            continue
        fetched += 1
        try:
            r = ctx.http_get(sm, max_bytes=2_000_000)
        except (requests.RequestException, ValueError) as exc:
            errors.append(f"sitemap {sm}: {str(exc)[:120]}")
            continue
        if r["status"] != 200:
            continue
        sources.append(sm)
        found, kids = parse_sitemap(r["text"])
        urls += found
        queue += kids[: max(0, 3 - fetched - len(queue))]
    data["sitemap"] = {"files_read": fetched, "urls": len(urls), "sample": urls[:5]}
    sens = _sensitive(urlsplit(u).path for u in urls)
    if sens:
        findings.append(finding("low", "Sitemap lists sensitive-looking URLs", "Pages submitted for indexing include admin/test/backup-style paths.", paths=sens[:10]))

    # --- indexing directives on the home page
    try:
        r = ctx.http_get(base + "/")
        xrt = r["headers"].get("x-robots-tag", "")
        meta = re.search(r'<meta[^>]+name=["\']robots["\'][^>]*content=["\']([^"\']+)', r["text"], re.I)
        data["home"] = {"status": r["status"], "x_robots_tag": xrt or None, "meta_robots": meta.group(1) if meta else None}
        if "noindex" in (xrt + (meta.group(1) if meta else "")).lower():
            findings.append(finding("info", "Home page is set to noindex", "A noindex directive keeps the home page out of search results."))
    except (requests.RequestException, ValueError) as exc:
        errors.append(f"home page: {str(exc)[:140]}")

    # --- Internet Archive (passive)
    try:
        rows = ctx.http_get(f"{CDX_URL}?url={host}/*&output=json&fl=timestamp,original&collapse=urlkey&limit=5000",
                            max_bytes=3_000_000)
        if rows["status"] == 200:
            import json as _json
            arch = archive_summary(_json.loads(rows["text"] or "[]"))
            data["archive"] = arch
            sources.append("https://web.archive.org (CDX)")
            if arch["risky_urls"]:
                findings.append(finding("medium", "Archived URLs with sensitive file types",
                                        "The Internet Archive holds URLs ending in backup/config/key-style extensions. They may be gone now; verify and rotate any secrets they held.",
                                        urls=arch["risky_urls"][:10]))
        else:
            errors.append(f"Internet Archive returned HTTP {rows['status']}")
    except (requests.RequestException, ValueError) as exc:
        errors.append(f"Internet Archive: {str(exc)[:140]}")

    # --- manual pack + optional provider
    data["exposure_queries"] = exposure_pack(host)
    if ctx.search_provider:
        hits = {}
        for item in data["exposure_queries"][:4]:
            try:
                hits[item["label"]] = (ctx.search_provider(item["query"]) or [])[:10]
            except Exception as exc:
                errors.append(f"search provider: {str(exc)[:120]}")
                break
        data["provider_results"] = hits
    else:
        data["provider_results"] = None
    summary = (f"{data['sitemap']['urls']} sitemap URL(s)"
               + (f", {data['archive']['unique_urls']} archived URL(s)" if "archive" in data else "")
               + ("; provider results included" if ctx.search_provider else "; run the exposure queries manually or configure a search provider"))
    return {"summary": summary, "data": data, "findings": findings, "sources": sources, "errors": errors}
