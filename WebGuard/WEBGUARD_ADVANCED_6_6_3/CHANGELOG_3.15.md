# WebGuard 3.15 - Dashboard motion

- Command Deck cards fade in, and its numbers count up.
- Loading placeholders shimmer in the Command Deck lists.
- New live attack feed rows highlight briefly.
- Tab switches fade.
- All motion is off with "reduce motion".
- Files: static/css/motion.css, static/js/motion.js, two lines in static/index.html.
- Security posture ring and score glide to new values.
- Open incidents card shows the change (+/-) for six seconds.
- Overview line chart of attack-like requests per minute (static/js/attack_trend.js), refreshed every 10 seconds.
- CyberDog: cyan eyes when calm, red eyes, outline and "!" on alert, scan line during a crawl (static/js/dog_states.js).
- Analyst: new insights animate in and high-severity ones are counted with "!". Report/export clicks are confirmed (static/js/analyst_motion.js).
- Chart now shows the current rate, high-severity dots and last updated time.
- Table under the live chart: 5-minute rows with request and high-severity counts.
