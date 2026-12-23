// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
// Run: node test_wg_logic.js   (pure helper functions used by the 3.15 dashboard features)
const assert = require('assert'); const L = require('./static/js/wg_logic.js');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok -', name); };

t('public targets accepted', () => { assert.strictEqual(L.isPublicTarget('8.8.8.8'), '8.8.8.8'); assert.strictEqual(L.isPublicTarget('https://Shop.Example.org/path?x=1'), 'Shop.Example.org'); assert.strictEqual(L.isPublicTarget('example.org:8443'), 'example.org'); assert.strictEqual(L.isPublicTarget('2606:4700::1111'), '2606:4700::1111'); });
t('private, local and invalid refused', () => { ['127.0.0.1', '10.1.2.3', '192.168.1.5', '172.16.0.1', '172.31.255.1', '169.254.1.1', '100.64.0.1', '0.0.0.0', '224.0.0.1', '256.1.1.1', 'localhost', 'router.lan', 'nas.local', '::1', 'fe80::1', 'fd00::1', 'not a host', '', null, undefined, '<script>'].forEach(v => assert.strictEqual(L.isPublicTarget(v), null, String(v))); assert.strictEqual(L.isPublicTarget('172.32.0.1'), '172.32.0.1'); });
t('next step is guidance by topic', () => { assert.match(L.nextStep({ title: 'Site down' }), /reachable/); assert.match(L.nextStep({ title: 'Certificate expires in 5 days' }), /certificate/i); assert.match(L.nextStep({ title: 'Content-Security-Policy header absent', source: 'scan' }), /header/); assert.match(L.nextStep({ source: 'correlation', title: 'x' }), /not proof/); assert.match(L.nextStep({}), /verify/); });
t('attention ranking: open only, by score then rank, limited', () => {
  const items = [{ title: 'a', score: 20, rank: 3, status: 'open' }, { title: 'b', score: 90, rank: 2 }, { title: 'c', score: 90, rank: 1, status: 'open' }, { title: 'd', score: 99, status: 'resolved' }, { title: 'e', score: 50, rank: 4, status: 'dismissed' }];
  assert.deepStrictEqual(L.rankAttention(items, 5).map(i => i.title), ['c', 'b', 'a']); assert.strictEqual(L.rankAttention(items, 1).length, 1); assert.deepStrictEqual(L.rankAttention(null), []);
});
t('age labels', () => { assert.strictEqual(L.ageLabel(5), 'just now'); assert.strictEqual(L.ageLabel(60), '1 min ago'); assert.strictEqual(L.ageLabel(600), '10 min ago'); assert.strictEqual(L.ageLabel(3600), '1 hour ago'); assert.strictEqual(L.ageLabel(7200), '2 hours ago'); assert.strictEqual(L.ageLabel(172800), '2 days ago'); });
t('freshness states', () => {
  const now = 1e12;
  assert.strictEqual(L.freshState(undefined, now, 60).state, 'waiting');
  assert.strictEqual(L.freshState({ lastOk: now - 30e3 }, now, 60).state, 'fresh');
  assert.strictEqual(L.freshState({ lastOk: now - 120e3 }, now, 60).state, 'stale');
  assert.strictEqual(L.freshState({ lastOk: now - 120e3, lastFail: now - 10e3 }, now, 600).state, 'failed');
  assert.strictEqual(L.freshState({ lastOk: now - 10e3, lastFail: now - 120e3 }, now, 60).state, 'fresh');   // a later success clears an old failure
  assert.strictEqual(L.freshState({ lastFail: now }, now, 60).state, 'failed');
});
t('freshness text and worst-of', () => {
  assert.strictEqual(L.freshText({ state: 'waiting' }), 'Waiting for data'); assert.strictEqual(L.freshText({ state: 'fresh', age: 100 }), 'Updated 2 min ago'); assert.strictEqual(L.freshText({ state: 'failed', age: null }), 'Unavailable');
  assert.match(L.freshText({ state: 'failed', age: 300 }), /Refresh failed · data from 5 min ago/); assert.match(L.freshText({ state: 'stale', age: 1000 }), /^Stale/);
  assert.strictEqual(L.worst([{ state: 'fresh' }, { state: 'stale' }, { state: 'failed' }]).state, 'failed'); assert.strictEqual(L.worst([]).state, 'waiting');
});
t('nice axis maximum', () => { [[0, 5], [3, 5], [5, 5], [6, 10], [11, 20], [21, 50], [51, 100], [101, 200], [451, 500], [501, 1000]].forEach(([v, e]) => assert.strictEqual(L.niceMax(v), e, String(v))); assert.strictEqual(L.niceMax(NaN), 5); });
t('smooth path: starts at first point, ends at last, never dips below the lowest value', () => {
  const pts = [[0, 100], [10, 20], [20, 100], [30, 100], [40, 60]], d = L.smoothPath(pts);
  assert.ok(d.startsWith('M0,100')); assert.ok(d.endsWith('40,60'));
  const ys = (d.match(/-?\d+(?:\.\d+)?,-?\d+(?:\.\d+)?/g) || []).map(s => Number(s.split(',')[1]));
  assert.ok(Math.max(...ys) <= 100.05, 'overshoot below the axis: ' + Math.max(...ys)); assert.ok(Math.min(...ys) >= 19.95);
  assert.strictEqual(L.smoothPath([]), ''); assert.strictEqual(L.smoothPath([[1, 2]]), 'M1,2');
});
t('easing moves toward the target and finishes', () => {
  let cur = [0, 10], done = false, steps = 0; const target = [10, 0];
  while (!done && steps < 200) { const r = L.easeTowards(cur, target, 0.2, 0.01); cur = r.vals; done = r.done; steps++; }
  assert.deepStrictEqual(cur, target); assert.ok(steps > 5 && steps < 60, 'steps ' + steps);
  assert.deepStrictEqual(L.easeTowards([1], [1], 0.2).done, true);
  assert.strictEqual(L.easeTowards([], [4], 0.5).vals[0], 4);
});
t('values slide with the window; new buckets start at zero', () => { assert.deepStrictEqual(L.alignByStart([60, 120, 180], [1, 2, 3], [120, 180, 240]), [2, 3, 0]); assert.deepStrictEqual(L.alignByStart(null, [], [60]), [0]); });
t('partition: open vs acknowledged vs snoozed; resolved dropped; open ranked and limited', () => {
  const items = [{ key: 'a', status: 'open', score: 50, rank: 3 }, { key: 'b', status: 'open', score: 90, rank: 1 }, { key: 'c', status: 'assigned', score: 99 }, { key: 'd', status: 'open', score: 70, rank: 2 }, { key: 'e', status: 'resolved', score: 100 }, { key: 'f', score: 10, rank: 9 }];
  const r = L.partitionAttention(items, { d: 2000 }, 1000, 2);
  assert.deepStrictEqual(r.open.map(i => i.key), ['b', 'a', 'f']); assert.deepStrictEqual(r.shown.map(i => i.key), ['b', 'a']);
  assert.deepStrictEqual(r.acked.map(i => i.key), ['c']); assert.deepStrictEqual(r.snoozed.map(i => i.key), ['d']);
  assert.strictEqual(L.partitionAttention(items, { d: 500 }, 1000).snoozed.length, 0);                 // an expired snooze wakes the item
  assert.deepStrictEqual(L.partitionAttention(null, null, 0).open, []);
});
t('duplicate keys are shown once, best score wins, occurrences add up, status applies to the key', () => {
  const dup = [{ key: 'x', score: 20, count: 2, status: 'open', title: 'low copy' }, { key: 'x', score: 60, count: 1, status: 'open', title: 'best copy' }, { key: 'y', score: 10, status: 'assigned' }, { key: 'y', score: 10, status: 'assigned' }];
  const d = L.dedupeByKey(dup); assert.strictEqual(d.length, 2); assert.deepStrictEqual([d[0].title, d[0].score, d[0].count], ['best copy', 60, 3]); assert.strictEqual(dup[0].count, 2);   // input not changed
  const r = L.partitionAttention(dup, {}, 0); assert.deepStrictEqual([r.open.length, r.acked.length], [1, 1]);
  assert.strictEqual(L.dedupeByKey([{ title: 'a' }, { title: 'b' }]).length, 2);                                                        // items without a key stay separate
});
t('prune snoozes: expired and unknown items removed', () => { assert.deepStrictEqual(L.pruneSnoozes({ a: 5000, b: 100, z: 9000 }, 1000, ['a', 'b']), { a: 5000 }); assert.deepStrictEqual(L.pruneSnoozes({ a: 5000, b: 100 }, 1000), { a: 5000 }); assert.deepStrictEqual(L.pruneSnoozes(null, 0, []), {}); });
t('diff since last visit', () => {
  const prev = { t: 1000, score: 80, sites: 3, open: [{ k: 'a', title: 'A' }, { k: 'b', title: 'B' }] }, cur = { t: 7200000 + 1000, score: 74, sites: 4, open: [{ k: 'b', title: 'B' }, { k: 'c', title: 'C', sev: 'High' }] };
  const d = L.diffSnapshots(prev, cur);
  assert.deepStrictEqual([d.first, d.newItems.map(o => o.k), d.goneItems.map(o => o.k), d.scoreDelta, d.siteDelta, d.ageSec, d.same], [false, ['c'], ['a'], -6, 1, 7200, false]);
  assert.strictEqual(L.diffSnapshots(prev, { t: 5000, score: 80, sites: 3, open: prev.open }).same, true);
  assert.strictEqual(L.diffSnapshots(null, cur).first, true); assert.strictEqual(L.diffSnapshots({}, cur).first, true);
  assert.strictEqual(L.diffSnapshots({ t: 1, score: null, sites: null, open: [] }, { t: 2, score: 70, sites: 1, open: [] }).scoreDelta, null);   // no score before: no delta
});
t('trend samples: gap, age and bad values', () => {
  let l = L.appendSample([], 0, 80, 600000, 1e9); l = L.appendSample(l, 300000, 70, 600000, 1e9); assert.strictEqual(l.length, 1);          // too soon
  l = L.appendSample(l, 600000, 70, 600000, 1e9); assert.strictEqual(l.length, 2);
  assert.strictEqual(L.appendSample(l, 700000, NaN, 600000, 1e9).length, 2); assert.strictEqual(L.appendSample(l, 5e6, 60, 600000, 1000000).length, 1);   // old points dropped
  assert.strictEqual(L.appendSample(null, 1, 50, 1, 10).length, 1);
});
t('trend summary', () => {
  assert.strictEqual(L.trendSummary([{ t: 1, score: 5 }], 2, 10).enough, false);
  const s = L.trendSummary([{ t: 0, score: 80 }, { t: 5, score: 90 }, { t: 10, score: 76 }], 10, 20); assert.deepStrictEqual([s.enough, s.first, s.last, s.delta, s.min, s.max], [true, 80, 76, -4, 76, 90]);
  assert.strictEqual(L.trendSummary([{ t: 0, score: 80 }, { t: 100, score: 70 }], 100, 50).enough, false);                                 // only one point inside the window
});
t('block list matching: ip, v4 network, website and subdomains', () => {
  const E = [{ kind: 'ip', value: '45.9.148.10' }, { kind: 'cidr', value: '185.220.0.0/16' }, { kind: 'domain', value: 'bad.example.org' }, { kind: 'ip', value: '2001:db8::1' }, { kind: 'cidr', value: '10.1.2.128/25' }];
  const m = v => { const r = L.matchBlock(v, E); return r && r.value; };
  assert.strictEqual(m('45.9.148.10'), '45.9.148.10'); assert.strictEqual(m(' 45.9.148.10:8080 '), '45.9.148.10'); assert.strictEqual(m('45.9.148.11'), null);
  assert.strictEqual(m('185.220.255.254'), '185.220.0.0/16'); assert.strictEqual(m('185.221.0.1'), null); assert.strictEqual(m('185.219.255.255'), null);
  assert.strictEqual(m('10.1.2.200'), '10.1.2.128/25'); assert.strictEqual(m('10.1.2.100'), null);                                     // /25 boundary
  assert.strictEqual(m('bad.example.org'), 'bad.example.org'); assert.strictEqual(m('https://WWW.Bad.Example.org/login'), 'bad.example.org'); assert.strictEqual(m('notbad.example.org'), null); assert.strictEqual(m('example.org'), null);
  assert.strictEqual(m('2001:DB8::1'), '2001:db8::1'); assert.strictEqual(m(''), null); assert.strictEqual(m(null), null); assert.strictEqual(L.matchBlock('1.2.3.4', null), null);
  assert.strictEqual(L.matchBlock('185.220.1.1', [{ kind: 'cidr', value: '2001:db8::/32' }]), null);                                     // a v6 network never matches a v4 address
});
console.log(n + ' tests passed');
