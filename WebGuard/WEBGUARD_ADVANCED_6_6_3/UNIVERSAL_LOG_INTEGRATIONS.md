# Universal live log integrations

WebGuard 3.5 reads **local log files** that the WebGuard process is permitted to access. Add one file, folder, or glob per line in Live Attack Map. An optional friendly label follows `|`.

## Supported formats

| Source | Format | Example path |
|---|---|---|
| Apache | Combined access log | `/var/log/apache2/access.log` |
| Nginx | Combined access log | `/var/log/nginx/access.log` |
| IIS | W3C Extended | `C:\\inetpub\\logs\\LogFiles\\W3SVC1` |
| Cloudflare | Logpush JSON Lines | `C:\\WebGuardLogs\\cloudflare.jsonl` |
| Custom server / reverse proxy | WebGuard JSON Lines schema | `/var/log/my-proxy/access.jsonl` |

Apache and Nginx should emit a Combined-compatible line containing remote IP, timestamp, request, status and (ideally) user-agent. IIS should include `date time c-ip cs-method cs-uri-stem sc-status`; `cs-uri-query` and `cs(User-Agent)` are used when available.

## Cloudflare Logpush

Configure a Logpush job for HTTP requests and include these fields:

- `ClientIP`
- `EdgeStartTimestamp`
- `ClientRequestMethod`
- `ClientRequestURI`
- `EdgeResponseStatus`
- `ClientRequestUserAgent`

Deliver JSON Lines to a destination that is mounted or securely synced to the computer running WebGuard. Add that local file path to Live Attack Map. WebGuard does not call Cloudflare APIs, ask for API tokens, or pull directly from R2/S3. Use a secure, least-privilege log shipper and protect the resulting logs because they can contain sensitive request paths and IP addresses.

## Custom JSON Lines schema

One JSON object per line. Required fields (one alias from each group):

```json
{"ip":"198.51.100.20","timestamp":"2026-12-02T01:00:00Z","method":"GET","path":"/.env","status":404,"user_agent":"Example client"}
```

- IP: `ip`, `clientIP`, `client_ip`, `remote_addr`, `source_ip`, or `c-ip`
- Timestamp: `timestamp`, `time`, `ts`, `@timestamp`, `Datetime`, or `EdgeStartTimestamp` (ISO-8601 or Unix seconds/milliseconds/nanoseconds)
- Path: `path`, `uri`, `request_uri`, `ClientRequestURI`, `ClientRequestPath`, or `cs-uri-stem`
- Status: `status`, `status_code`, `http_status`, `EdgeResponseStatus`, `OriginResponseStatus`, or `sc-status`
- Optional method: `method`, `request_method`, `ClientRequestMethod`, or `cs-method`
- Optional user-agent: `user_agent`, `ua`, `ClientRequestUserAgent`, or `cs(User-Agent)`

## How to verify

1. Add the actual log path(s) and friendly labels in Live Attack Map.
2. Select **Start watching**.
3. The Universal Log Integrations panel reports formats detected in readable files. `Empty / waiting for log data`, `Unknown format`, and `Unreadable` are not healthy/connected states.
4. Generate ordinary authorised website traffic and confirm the request counter changes. Attack indicators appear only if genuine log entries match WebGuard's detection rules.
5. Do not use bundled fixtures or generated sample traffic; 3.5 removes the sample-log package.

## Limitations and privacy

- The watcher polls local files; it does not install agents or configure servers remotely.
- A cloud destination must be delivered to a local file by your own secure log shipping/mounting process.
- Log rotation and partial final lines are handled by the existing tailer.
- Only parsed request fields are kept in the in-memory event list; raw lines are not returned by the API.
- Public source IP geolocation is approximate and may identify a CDN, proxy or hosting edge, not the visitor's physical location. Do not interpret country as nationality or attribution.
- Attack classifications are investigation indicators, not confirmation that an attack succeeded.
