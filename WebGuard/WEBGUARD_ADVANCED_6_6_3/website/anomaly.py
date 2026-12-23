# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Small, dependency-free anomaly ranking for crawled pages (robust z-score on page features).

It only ranks pages that look unusual compared with the rest of the same site, so a person
knows where to look first. It is a prioritisation signal, not a vulnerability or risk label.
"""
from statistics import median

FEATURES = ('html_bytes', 'link_count', 'inbound_links', 'missing_headers', 'indicator_count')
MIN_PAGES = 5
THRESHOLD = 3.5  # modified z-score; 3.5 is the usual outlier cut-off (Iglewicz & Hoaglin)


def _robust_z(values):
    med = median(values)
    mad = median(abs(v - med) for v in values)
    if mad == 0:  # most values identical: fall back to mean absolute deviation
        mean_dev = sum(abs(v - med) for v in values) / len(values)
        return [0.0 if mean_dev == 0 else (v - med) / (1.253314 * mean_dev) for v in values]
    return [0.6745 * (v - med) / mad for v in values]


def score_pages(rows):
    """rows: list of dicts holding the FEATURES. Returns one dict per row."""
    if len(rows) < MIN_PAGES:
        return [{'score': None, 'flagged': False, 'reason': f'Needs at least {MIN_PAGES} pages'} for _ in rows]
    z = {f: _robust_z([float(r.get(f, 0) or 0) for r in rows]) for f in FEATURES}
    out = []
    for i in range(len(rows)):
        per = {f: z[f][i] for f in FEATURES}
        top = max(per, key=lambda f: abs(per[f]))
        score = round(abs(per[top]), 2)
        flagged = score >= THRESHOLD
        direction = 'higher' if per[top] > 0 else 'lower'
        out.append({'score': score, 'flagged': flagged,
                    'reason': (f"{top.replace('_', ' ')} is unusually {direction} than other pages" if flagged
                               else 'Within the normal range for this site')})
    return out
