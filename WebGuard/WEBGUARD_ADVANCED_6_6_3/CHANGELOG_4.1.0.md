# WebGuard Sentinel Intelligence 4.1.0

## Added
- Interactive observed-entity graph: select a source, site or path to inspect its actual neighbouring relationships and event counts.
- Stable, privacy-conscious event evidence references derived from normalized event fields; raw access-log lines are not exposed.
- Chronological incident-reconstruction groupings by shared source IP and site, with explicit non-attribution language.
- Separate incident-context records so queue entries are visible without implying they were caused by a particular log event.
- Relationship link counts and an expanded evidence timeline.

## Preserved
- Existing website scanner, Digital Trust Intelligence, SSL/TLS monitoring, Investigation Engine, Live Attack Monitor and incident queue.
- Real configured access-log telemetry only; replay events and non-public source addresses remain excluded from Sentinel's public-source analysis.
- Explicit NO DATA states. No synthetic events, sample IPs, fabricated locations or invented findings.

## Interpretation and safety
- Shared source/site/path attributes are correlations, not proof of common ownership or attribution.
- A classified request is an attack-like indicator, not proof that an attack succeeded or that a site was compromised.
- Incident context and scan exposure are displayed separately from log-derived behaviour.
