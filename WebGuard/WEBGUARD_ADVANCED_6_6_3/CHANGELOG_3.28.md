# WebGuard 3.28 - Overview redesigned to the approved layout

The Overview home screen (3.27) now matches the design picture you sent, card for card.

## Layout
1. Header: "Overview · one home screen", with **Start website scan** and **Add monitor**.
2. **Setup banner** (amber): "Setup checklist · 1 of 3 done. Next: connect a log source." with **Continue setup**, which opens the next step.
   It reads the existing checklist, which stays in the page (hidden) and keeps updating, and the banner disappears when every step is done.
3. **Four key numbers**: Posture, Open incidents, Sites likely on IIS, Certs <= 30 days. Each whole card is a link to the panel that owns it.
4. **Live chart** ("6 this minute · live", red dots for high severity) beside **one Needs attention list**: IIS-looking sites first, then
   certificates close to expiry, then the top open incidents. Each item links to its panel. "All open items, with actions" opens the full
   incident panel (Acknowledge / Snooze / Resolve), which continues below.
5. **Since your last visit**, **Block list** and **Sites and web servers**.
6. **NIST CSF 2.0 coverage** (the strongest and the weakest function, with a link to all six), **Certificate expiry** (90 days) and
   **Everything else** (the other tabs).
The full original panels (posture details, full NIST panel with its download, incident queue) continue below the summary as the detail.

## Fixes found on the way
- Link colours: the site's global link style turned card text purple; the cards now keep their own colours.
- "Since your last visit" could stay on "Loading..." when the first data update arrived before the incident queue was ready (an old race in
  the app). The Overview now asks for one more update shortly after load.

## Honest notes
- Everything shown is computed from your own data; there is no sample data. Posture shows "No score yet" until a website monitor exists.
- The picture's "+4 this week" is not shown: WebGuard keeps no weekly posture history on the server.
- In the picture, Since your last visit lists counts such as "1 certificate renewed"; the real panel reports what WebGuard tracks (new and closed open items, score and
  site changes).

## Files
`website/static/js/command.js` (rewritten), `static/css/decision.css`, `static/index.html` (`v3.28`), `website/test_index_scripts.py`.

## To undo
The 3.27 zip has the previous Overview; 3.26 has the separate Command view tab.
