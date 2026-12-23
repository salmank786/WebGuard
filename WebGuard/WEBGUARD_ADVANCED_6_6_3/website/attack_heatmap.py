# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Attack heatmap: counts attack-like requests per day and hour (UTC) from the events already held in memory.

Read-only and standard library only. It never invents data: an hour with no recorded event is simply 0.
Events live in memory (see attack_logs.MAX_EVENTS) and are lost when WebGuard restarts, so the grid shows
what the running watcher has seen, not a permanent history.
"""
import time

MIN_DAYS, MAX_DAYS = 1, 30


def build(events, now=None, days=7):
    """Return a days x 24 grid (oldest day first) plus totals and the busiest hour."""
    now = time.time() if now is None else now
    try:
        days = int(days)
    except (TypeError, ValueError):
        days = 7
    days = max(MIN_DAYS, min(MAX_DAYS, days))
    today = int(now // 86400)
    first = today - days + 1
    grid = [[0] * 24 for _ in range(days)]
    total = 0
    for e in events or []:
        ts = e.get('ts') if isinstance(e, dict) else None
        if isinstance(ts, bool) or not isinstance(ts, (int, float)):
            continue
        day = int(ts // 86400)
        if day < first or day > today:
            continue
        grid[day - first][int(ts % 86400 // 3600)] += 1
        total += 1
    labels = [time.strftime('%a %d %b', time.gmtime((first + i) * 86400)) for i in range(days)]
    by_hour = [sum(row[h] for row in grid) for h in range(24)]
    peak = None
    if total:
        count, di, hr = max((grid[d][h], d, h) for d in range(days) for h in range(24))
        peak = {'day': labels[di], 'hour': hr, 'count': count}
    return {'days': labels, 'grid': grid, 'by_hour': by_hour, 'total': total,
            'max': max((max(r) for r in grid), default=0), 'peak': peak, 'timezone': 'UTC'}
