# WebGuard Advanced 6.5.1

## Global Threat Intelligence Map improvements
- Added severity filtering for geolocated attack-like request markers, including informational events.
- Added a live map summary showing visible geolocated IPs and observed request totals.
- Improved marker hover titles and keyboard-accessible marker details.
- Marker details now show approximate coordinates and last-observed time.
- Strengthened the visible geolocation caveat: coordinates may represent CDN, VPN, proxy or hosting infrastructure, not an attacker.
- Added coordinate validation before rendering markers.
- No synthetic map markers or simulated attacks are introduced; the map remains driven by real events from configured access logs.

## Validation
- JavaScript syntax check passed for `website/static/js/lmi.js`.
- Python compilation passed for `website` and `secure`.
- Targeted tests passed: 22 tests across LMI events, geolocation and attack pulse.
