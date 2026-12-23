# WebGuard 4.4.2 - Global Threat Intelligence: motion from country to country

## Fixed
- **Moving dots were hidden** whenever the computer's own "reduce animations" setting was on (common on Windows), so the map looked still. Motion now follows WebGuard's own Display > Reduce motion switch. A **Pause motion / Play motion** button on the map stops or starts it at any time.
- **Arcs ended at six regional hubs**, not at countries. Each arc now runs from the country where the reported infrastructure is hosted to a different, named destination country (United States, Germany, Hong Kong, Brazil, Nigeria, Australia), with a label on each.

## Changed
- Animation is drawn by script (a comet with a fading tail, easing in and out) instead of the old SVG motion element. It pauses when the panel is hidden.
- The indicator list shows the route, for example `RU→DE`.
- The API gives each indicator `dest_cc` and `dest_country`. All existing fields are unchanged.

## Honest by design (unchanged)
Arcs are an illustration of where reported malicious infrastructure is hosted. They are not observed attacks on your websites, and the destination countries are illustrative.

## Files
`website/threat_flow.py`, `website/static/js/threat_flow.js`, `website/static/css/extras.css`, `website/test_threat_flow.py`.
