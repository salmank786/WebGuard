# WebGuard 3.18 - Block list (marking only) and export

Real data only: the list starts **empty**, nothing is seeded, and every entry is one you add. Entries are stored in WebGuard's own history
database (table `block_list`) and each add, remove and export is written to the audit log.

## What it does
- **Mark** an IP address, an IP network (such as `203.0.113.0/24`) or a website. Input is validated; networks wider than /16 (IPv6: /32) and
  malformed or dangerous text are refused with a plain message. Pasting a URL keeps just the host.
- **Highlight and count**: listed IPs and websites show a **LISTED** chip in every table (Live Attacks, Top sources, Needs a closer look,
  threat-flow list, etc.). The Overview and the Incidents tab count entries and the **attack-like requests from listed sources in the last hour**
  (from the real access-log events). IPv4 networks match by range; a website entry also covers its subdomains.
- **Add from anywhere**: right-click (or Menu key / Shift+F10) an IP or website in a table: Investigate, Add to block list, Copy. Adding from a
  table shows a 7-second **Undo**.
- **Export** for you to apply elsewhere: plain list, nginx `deny`, Apache 2.4 `Require not ip`, iptables/ip6tables, ufw, websites only, CSV.

## Safety design
- **Nothing is blocked.** WebGuard never changes a firewall, server or network setting; the exports are text files you review and apply yourself.
- Private, loopback, link-local, documentation and other non-public addresses are **never exported**, so a list can not lock you out by accident.
- Exports are built only from parsed values (`ipaddress`), never from free text, so an entry can not inject rules; CSV cells that start with a
  formula character are neutralised. Every export file starts with a "review before use" header.

## Files
`website/blocklist.py`, routes in `server.py` (`GET/POST /api/blocklist`, `DELETE /api/blocklist/<id>`, `GET /api/blocklist/export?format=`),
`attack_logs.py` (`events_since`), `static/js/blocklist.js`, `wg_logic.js` (`matchBlock`), styles in `decision.css`,
`website/test_blocklist.py` (13 tests, temporary database) and `test_wg_logic.js` (18 tests).

## Limits
IPv6 networks are matched on the server (counts) but are highlighted in tables only for exact IPv6 addresses. Hits count attack-like requests
seen by WebGuard's access-log watcher; they say nothing about traffic WebGuard does not see.
