# WebGuard Advanced 5.0.0 — Unified SOC

## New: integrated IDS / IPS Security Centre
- Added an IDS / IPS tab and a dedicated Security Intelligence card on the main Overview.
- IDS status and event evidence are derived from the existing configured real access-log watcher (IIS W3C, Apache/Nginx combined logs, Cloudflare Logpush JSONL, or supported custom JSONL).
- Shows observed event categories, source status, latest event evidence and explicit `NO DATA`, `UNAVAILABLE`, and `ACTIVE` states.
- Added manually confirmed Windows Defender Firewall inbound IP blocking and removal for globally routable public IP addresses only.
- IPS is disabled for action unless WebGuard is running elevated and all Windows Firewall profiles are verified enabled.
- Added administrator allowlist support through `WEBGUARD_IPS_ALLOWLIST` (comma-separated public IP addresses).
- Added same-origin checks, explicit confirmation, no automatic blocking, action audit history, and failed-action records.
- Private, loopback, link-local, reserved and documentation IP ranges are rejected. The allowlist is checked before new blocks; unblocking remains possible for an allowlisted address.
- Firewall actions affect only the Windows host running WebGuard; they are not upstream, cloud-edge or remote-server protection.

## Coverage and limitations
- This release provides application-level IDS indicators from access logs. It is not a packet-level network IDS.
- Suricata or another network sensor is not connected in this release; the dashboard states this limitation rather than implying network visibility.
- A suspicious request is a detection indicator, not proof of successful compromise.
- Existing scanner, Sentinel Intelligence, Digital Trust Intelligence, dependency graph, investigation tools, and live attack monitor are retained.

## Validation
- Python compilation and JavaScript syntax checks run.
- Unit tests cover public-IP validation, non-global address rejection, administrator allowlist behaviour, IDS evidence state, and persistent action audit.
- Full Flask route/integration tests were not run in the build environment because Flask is not installed there.
