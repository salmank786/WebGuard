# WebGuard Advanced 4.6.2

## Live access-log monitoring

- Added a Server-Sent Events endpoint at `/api/attack-logs/stream` for newly parsed attack-like events from configured local access logs.
- Reduced the access-log watcher polling interval from 3 seconds to 1 second.
- Live Attacks now receives event notifications over a persistent browser stream and refreshes the event feed when new evidence arrives. A 15-second snapshot refresh remains as a fallback for counters and reconnection resilience.
- Sentinel Intelligence refreshes when new attack-like log evidence is emitted, with a 30-second fallback refresh.
- SSE reconnects automatically and uses event IDs to resume from the last delivered sequence.

## Evidence and limitations

- This is near-real-time monitoring, not packet-level network inspection. End-to-end latency depends on the 1-second local log polling interval and the web server's log flush behaviour.
- Only events present in configured access logs can be observed. Normal requests that do not match WebGuard's fixed detection rules do not appear as attack indicators.
- A detected request is an attack-like attempt, not proof of successful compromise. IP geolocation is approximate and is not attacker attribution.
- No demo traffic, fabricated events, or synthetic attack data is generated.
