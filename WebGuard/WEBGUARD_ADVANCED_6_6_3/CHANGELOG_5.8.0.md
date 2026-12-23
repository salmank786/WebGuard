# WebGuard Advanced 5.8.0

## NIST CSF 2.0 action plan (new tab in Global Threat Intelligence)
- New tab "CSF action plan". For each of the 22 CSF 2.0 categories you record your status (Not started, In progress, Done), an owner, proof (a link or short note) and a review date.
- Two separate pictures, never mixed: blue = what WebGuard can see (from /api/csf-coverage, unchanged); green = what you confirmed. A category only counts as confirmed when it is Done AND has proof.
- Policy and checklist templates for GV.OC, GV.RM, GV.RR, GV.PO, GV.SC, PR.AA, PR.AT, RC.RP and RC.CO (copy or download as Markdown). They are plain starting points, not legal or audit advice.
- "Next 3 actions": overdue reviews first, then in-progress items, then uncovered categories.
- One-page report: Save as PDF (opens a print window built from escaped text) or download Markdown.
- It is a tracker, not a compliance certificate. Entries are saved in this browser only (localStorage). "Clear my entries" removes them.
- No new server endpoints; only reads /api/csf-coverage. WebGuard's own ratings are not changed. The CSF coverage list gains one feature entry under GV.OV (still Partly).
- New files: static/js/csf_plan.js, static/css/csf_plan.css, test_csf_plan.py.

## Carried from 5.7.0
- Tabs in Global Threat Intelligence, "Attacks on your sites (last hour)" and the Your sites tab. The live attacks map was removed.
