# WebGuard Advanced 3.7 - Investigation links

The Investigation Engine is now connected to the Incident Queue, the Live Attack Map and a built-in source check. Everything
is read-only on existing data; the attack-event store, the watcher and the case store are not changed.

## Added
- **Investigation findings in the Incident Queue** (`investigation/queue_bridge.py`). Findings of low severity and above from saved
  *domain* investigations appear as queue items with source `investigation`, scored 90/70/45/20 for critical/high/medium/low,
  with the normal assign/resolve/close workflow. For each domain and module the newest clean result is authoritative; a newer
  partial result (some lookups failed) never erases an earlier finding. The `threat` and `geo` modules are skipped (attack-log and
  threat-feed items already exist; geo is info-only), IP-target cases are not queued, and info-level findings are not queued.
  Item age counts from the first of the consecutive cases that reported the finding.
- **Verify fix for investigation items** (`POST /api/incidents/verify`). Re-runs only the module behind the finding, with the
  authorisation the original case had, saves the result as a new case, and records *verified fixed*, *still detected* or
  *inconclusive* (a failed or partial re-run is never reported as fixed). *Verified fixed* closes the item.
- **Attacker profile** (`attacker_profile.py`; `GET /api/attacker-profile`, `POST /api/attacker-profile/investigate`). Click any source
  IP in the live feed, top sources or closer-look table to see what it did (requests, first/last seen, attack types, statuses, whether
  a payload got an HTTP 2xx) and, after a confirmed lookup, its network owner, ASN, prefix, reverse DNS, approximate location and
  threat-feed match. Only public IPs that appear in the attack events currently held in memory can be profiled.
- **Attacker networks** (`GET /api/attacker-profile/groups`, `POST /api/attacker-profile/networks`). Groups observed attackers by
  origin ASN ("5 attackers share one hosting network") and labels hosting/cloud networks. A confirmed bulk lookup covers up to 12 of
  the busiest IPs that have no record yet. Results are cached in one new table, `attacker_networks` (500 newest rows); bulk lookups
  are not saved as investigation cases, so they can never push your own investigations out of the case store.
- **Source self-test** (`investigation/selftest.py`; `POST /api/investigation/selftest`; button in the Investigate tab). Checks the
  eight public sources the engine uses (Cloudflare DoH, RDAP domain and IP data, Team Cymru, crt.sh, Internet Archive, the shared
  location provider, the Feodo threat feed) with a harmless known domain and IP and reports *working*, *rate limited*, *failed* or
  *unexpected reply* with timing. A source that cannot be queried is reported as failed, never as "nothing found". Nothing is stored.

## Privacy and safety
- Network lookups and the self-test send IP addresses or well-known names to the same public services a normal investigation uses.
  The dashboard asks for confirmation before sending an observed attacker IP. Observed IPs are never contacted directly: only passive
  modules run (`ip_asn`, `geo`, `threat`).
- A shared network is a lead, not proof of one actor; hosting, cloud and VPN networks carry many unrelated customers. Every panel says so.
- All text from logs and lookups is inserted with `textContent` (no `innerHTML`) in the new frontend code.

## Frontend
- New files: `static/js/investigation_links.js`, `static/css/investigation_links.css`. Small edits in `dashboard.js` make source IPs
  clickable and allow the Verify button on investigation items. Works with every theme (uses the existing colour tokens).

## Tests
- New: `test_investigation_links.py` (15) and `test_investigation_links_routes.py` (12). No network is used; lookups are injected fakes.
- Checked in headless Chromium with sample data and faked lookups: investigation items in the queue, Verify fix reaching *verified
  fixed*, IP profile, confirmed lookups, network grouping (shared network box), the self-test table, no JavaScript errors.

## Not verified here
- The eight live sources were not reached from the build environment (no internet), so the self-test and lookups were exercised with
  fakes. Please press **Run source self-test** on your machine once; it will show at once which sources work for you.
- Existing, unchanged behaviour: `test_threat_intel.py` still needs `plotly`, and `test_security_analyst.py` contains no tests.
