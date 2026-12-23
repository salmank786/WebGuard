// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.15: pure helper functions for the decision features (no DOM, no network). Tested with `node test_wg_logic.js`. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory(); else root.WGLogic = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';
  var IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/, IPV6 = /^[0-9a-f:]{3,}:[0-9a-f:]*$/i, DOMAIN = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;

  function hostOf(v) {
    v = String(v == null ? '' : v).trim().replace(/^https?:\/\//i, '').split(/[/?#]/)[0];
    if (/^[^:]+:\d+$/.test(v)) v = v.split(':')[0];          // host:port -> host (IPv6 has several colons and is left alone)
    return v;
  }

  /* Returns the host to investigate when v is a public IP or a public-looking domain, else null. Private, loopback and link-local
     addresses and local names are refused so no useless "Investigate" link is offered. */
  function isPublicTarget(v) {
    var h = hostOf(v);
    if (!h || h.length > 253) return null;
    var m = IPV4.exec(h);
    if (m) {
      var o = m.slice(1).map(Number);
      if (o.some(function (n) { return n > 255; })) return null;
      if (o[0] === 0 || o[0] === 10 || o[0] === 127 || o[0] >= 224) return null;
      if (o[0] === 169 && o[1] === 254) return null;
      if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return null;
      if (o[0] === 192 && o[1] === 168) return null;
      if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return null;
      return h;
    }
    if (IPV6.test(h)) return /^(::1?$|fe[89ab]|f[cd])/i.test(h) ? null : h;
    if (DOMAIN.test(h)) return /(^|\.)(localhost|local|internal|lan|home|test|invalid|localdomain)$/i.test(h) ? null : h;
    return null;
  }

  /* Rule-based, general guidance. It is a suggestion to review, never a statement that something is compromised. */
  function nextStep(item) {
    var src = String(item && item.source || '').toLowerCase(), t = String(item && item.title || '').toLowerCase();
    if (/down|unreachable|uptime|timeout/.test(t)) return 'Check the site is reachable, then review hosting status and recent changes.';
    if (/certificate|tls|ssl|expir/.test(t)) return 'Renew or replace the certificate before it expires, then re-check.';
    if (/dns/.test(t)) return 'Compare the DNS records with what you expect and look for unplanned changes.';
    if (/header/.test(t)) return 'Add the missing security header in the web server or CDN configuration, then re-scan.';
    if (src === 'correlation' || /feed|indicator/.test(t)) return 'Check why the site resolves to this address, and investigate it. A feed match is a lead, not proof.';
    if (src === 'attack' || /attack|login|scan/.test(t)) return 'Review the matching requests in Live Attacks and confirm what the server answered.';
    if (src === 'scan') return 'Review the finding, verify it manually, fix it and re-scan.';
    return 'Review the evidence, then verify it manually before acting.';
  }

  /* Open items only, most urgent first (score, then the queue rank), limited to `limit`. */
  function rankAttention(items, limit) {
    var open = (Array.isArray(items) ? items : []).filter(function (i) {
      var s = String(i && i.status || 'open').toLowerCase();
      return i && s !== 'resolved' && s !== 'closed' && s !== 'dismissed';
    });
    open.sort(function (a, b) { return (b.score || 0) - (a.score || 0) || (a.rank || 0) - (b.rank || 0); });
    return open.slice(0, limit == null ? 5 : limit);
  }

  function ageLabel(sec) {
    sec = Math.max(0, Math.round(sec));
    if (sec < 45) return 'just now';
    if (sec < 90) return '1 min ago';
    if (sec < 3600) return Math.round(sec / 60) + ' min ago';
    if (sec < 86400) { var h = Math.round(sec / 3600); return h + (h === 1 ? ' hour ago' : ' hours ago'); }
    var d = Math.round(sec / 86400); return d + (d === 1 ? ' day ago' : ' days ago');
  }

  /* rec = {lastOk, lastFail} in ms (or undefined). The latest attempt wins: a failure after the last success is "failed". */
  function freshState(rec, nowMs, staleSec) {
    if (!rec || (!rec.lastOk && !rec.lastFail)) return { state: 'waiting', age: null };
    var age = rec.lastOk ? (nowMs - rec.lastOk) / 1000 : null;
    if (rec.lastFail && (!rec.lastOk || rec.lastFail > rec.lastOk)) return { state: 'failed', age: age };
    return { state: age > staleSec ? 'stale' : 'fresh', age: age };
  }

  function freshText(fs) {
    if (fs.state === 'waiting') return 'Waiting for data';
    if (fs.state === 'failed') return fs.age == null ? 'Unavailable' : 'Refresh failed · data from ' + ageLabel(fs.age);
    if (fs.state === 'stale') return 'Stale · ' + ageLabel(fs.age);
    return 'Updated ' + ageLabel(fs.age);
  }

  /* Several sources behind one panel: the worst state wins. */
  function worst(states) {
    var order = ['failed', 'stale', 'waiting', 'fresh'];
    for (var i = 0; i < order.length; i++) if (states.some(function (s) { return s.state === order[i]; })) return states.filter(function (s) { return s.state === order[i]; })[0];
    return { state: 'waiting', age: null };
  }

  /* ---- live chart helpers ---- */
  /* Smallest "nice" axis maximum (5, 10, 20, 50, 100, 200 ...) that is at least n. */
  function niceMax(n) {
    n = Math.max(5, Number(n) || 0);
    var mag = Math.pow(10, Math.floor(Math.log(n) / Math.LN10));
    var steps = [1, 2, 5, 10];
    for (var i = 0; i < steps.length; i++) if (steps[i] * mag >= n) return Math.max(5, steps[i] * mag);
    return 10 * mag;
  }
  /* Monotone cubic path through [x, y] points: smooth, and never overshoots below the lowest point (so a count never draws below 0). */
  function smoothPath(p) {
    var n = p.length, r = function (v) { return Math.round(v * 10) / 10; };
    if (!n) return '';
    if (n === 1) return 'M' + r(p[0][0]) + ',' + r(p[0][1]);
    var dx = [], m = [], t = [], i;
    for (i = 0; i < n - 1; i++) { dx[i] = p[i + 1][0] - p[i][0] || 1; m[i] = (p[i + 1][1] - p[i][1]) / dx[i]; }
    t[0] = m[0]; t[n - 1] = m[n - 2];
    for (i = 1; i < n - 1; i++) t[i] = m[i - 1] * m[i] <= 0 ? 0 : (m[i - 1] + m[i]) / 2;
    for (i = 0; i < n - 1; i++) {
      if (m[i] === 0) { t[i] = 0; t[i + 1] = 0; continue; }
      var a = t[i] / m[i], b = t[i + 1] / m[i], s2 = a * a + b * b;
      if (s2 > 9) { var k = 3 / Math.sqrt(s2); t[i] = k * a * m[i]; t[i + 1] = k * b * m[i]; }
    }
    var d = 'M' + r(p[0][0]) + ',' + r(p[0][1]);
    for (i = 0; i < n - 1; i++) d += ' C' + r(p[i][0] + dx[i] / 3) + ',' + r(p[i][1] + t[i] * dx[i] / 3) + ' ' + r(p[i + 1][0] - dx[i] / 3) + ',' + r(p[i + 1][1] - t[i + 1] * dx[i] / 3) + ' ' + r(p[i + 1][0]) + ',' + r(p[i + 1][1]);
    return d;
  }
  /* Move each value a fraction k of the way to its target; done when every value is within eps. */
  function easeTowards(cur, target, k, eps) {
    var done = true, out = target.map(function (t, i) {
      var c = cur[i] == null ? t : cur[i], v = c + (t - c) * k;
      if (Math.abs(t - v) <= (eps == null ? 0.01 : eps)) return t;
      done = false; return v;
    });
    return { vals: out, done: done };
  }
  /* When the window slides by a minute, keep the values already shown for buckets that still exist; new buckets start at 0. */
  function alignByStart(prevStarts, prevVals, nextStarts) {
    var map = {}; (prevStarts || []).forEach(function (s, i) { map[s] = prevVals[i]; });
    return nextStarts.map(function (s) { return map[s] != null ? map[s] : 0; });
  }

  /* ---- acknowledge / snooze ---- */
  /* Split queue items for the attention card. open = status open and not snoozed (ranked), acked = status assigned,
     snoozed = open but snoozed in this browser until a later time (snooze = {key: untilMs}). Resolved/closed items are left out. */
  /* The queue can hold the same finding several times (e.g. one per saved scan) under one key, and a status applies to the key.
     Show each key once: the highest score wins, and occurrences are added up. */
  function dedupeByKey(items) {
    var by = {}, order = [];
    (Array.isArray(items) ? items : []).forEach(function (i) {
      if (!i) return;
      var k = i.key == null ? '#' + order.length : i.key, cur = by[k];
      if (!cur) { by[k] = Object.assign({}, i); order.push(k); return; }
      var n = (cur.count || 1) + (i.count || 1);
      if ((i.score || 0) > (cur.score || 0)) by[k] = Object.assign({}, i);
      by[k].count = n;
    });
    return order.map(function (k) { return by[k]; });
  }
  function partitionAttention(items, snooze, nowMs, limit) {
    var open = [], acked = [], snoozed = [];
    dedupeByKey(items).forEach(function (i) {
      if (!i) return;
      var st = String(i.status || 'open').toLowerCase();
      if (st === 'assigned') acked.push(i);
      else if (st === 'open') ((snooze && snooze[i.key] > nowMs) ? snoozed : open).push(i);
    });
    return { open: rankAttention(open, 99999), acked: acked, snoozed: snoozed, shown: rankAttention(open, limit == null ? 5 : limit) };
  }
  /* Keep only snoozes that are still in the future and that belong to an item still in the queue. */
  function pruneSnoozes(snooze, nowMs, keys) {
    var out = {}, ok = {}; (keys || []).forEach(function (k) { ok[k] = 1; });
    Object.keys(snooze || {}).forEach(function (k) { if (snooze[k] > nowMs && (!keys || ok[k])) out[k] = snooze[k]; });
    return out;
  }

  /* ---- what changed since the last visit ---- */
  /* snapshot = {t (ms), score (number|null), sites (number|null), open: [{k, title, sev}]} */
  function diffSnapshots(prev, cur) {
    if (!prev || !prev.t) return { first: true, newItems: [], goneItems: [], scoreDelta: null, siteDelta: null, ageSec: null, same: false };
    var pk = {}, ck = {};
    (prev.open || []).forEach(function (o) { pk[o.k] = o; });
    (cur.open || []).forEach(function (o) { ck[o.k] = o; });
    var newItems = (cur.open || []).filter(function (o) { return !pk[o.k]; }), goneItems = (prev.open || []).filter(function (o) { return !ck[o.k]; });
    var sd = prev.score != null && cur.score != null ? cur.score - prev.score : null, std = prev.sites != null && cur.sites != null ? cur.sites - prev.sites : null;
    return { first: false, newItems: newItems, goneItems: goneItems, scoreDelta: sd, siteDelta: std, ageSec: Math.max(0, (cur.t - prev.t) / 1000), same: !newItems.length && !goneItems.length && !sd && !std };
  }

  /* ---- score trend ---- */
  /* Add a sample at most every minGapMs, drop samples older than maxAgeMs. Returns a new list [{t, score}]. */
  function appendSample(list, t, score, minGapMs, maxAgeMs) {
    var out = (Array.isArray(list) ? list : []).filter(function (p) { return p && t - p.t <= maxAgeMs; });
    if (typeof score !== 'number' || isNaN(score)) return out;
    var last = out[out.length - 1];
    if (!last || t - last.t >= minGapMs) out.push({ t: t, score: score });
    return out;
  }
  function trendSummary(list, nowMs, windowMs) {
    var pts = (Array.isArray(list) ? list : []).filter(function (p) { return nowMs - p.t <= windowMs; });
    if (pts.length < 2) return { pts: pts, enough: false };
    var vals = pts.map(function (p) { return p.score; });
    return { pts: pts, enough: true, first: vals[0], last: vals[vals.length - 1], delta: vals[vals.length - 1] - vals[0], min: Math.min.apply(null, vals), max: Math.max.apply(null, vals) };
  }

  /* ---- block list (marking only) ---- */
  function ipv4ToInt(s) {
    var m = IPV4.exec(String(s)); if (!m) return null;
    var o = m.slice(1).map(Number); if (o.some(function (n) { return n > 255; })) return null;
    return ((o[0] * 256 + o[1]) * 256 + o[2]) * 256 + o[3];
  }
  /* The first block-list entry that a cell value falls under, or null. entries = [{kind: 'ip'|'cidr'|'domain', value}].
     IPv4 networks are matched here; IPv6 networks are matched on the server only (an IPv6 address matches an exact IPv6 entry).
     A website entry also covers its subdomains. */
  function matchBlock(value, entries) {
    var v = hostOf(value).toLowerCase(); if (!v || !Array.isArray(entries)) return null;
    var n = ipv4ToInt(v);
    for (var i = 0; i < entries.length; i++) {
      var e = entries[i], ev = String(e.value || '').toLowerCase();
      if (e.kind === 'ip' && ev === v) return e;
      if (e.kind === 'domain' && n === null && (v === ev || v.slice(-(ev.length + 1)) === '.' + ev)) return e;
      if (e.kind === 'cidr' && n !== null && ev.indexOf('.') > 0) {
        var parts = ev.split('/'), base = ipv4ToInt(parts[0]), len = parseInt(parts[1], 10);
        if (base === null || !(len >= 0 && len <= 32)) continue;
        var size = Math.pow(2, 32 - len);
        if (Math.floor(n / size) === Math.floor(base / size)) return e;
      }
    }
    return null;
  }

  return { matchBlock: matchBlock, dedupeByKey: dedupeByKey, partitionAttention: partitionAttention, pruneSnoozes: pruneSnoozes, diffSnapshots: diffSnapshots, appendSample: appendSample, trendSummary: trendSummary, niceMax: niceMax, smoothPath: smoothPath, easeTowards: easeTowards, alignByStart: alignByStart, hostOf: hostOf, isPublicTarget: isPublicTarget, nextStep: nextStep, rankAttention: rankAttention, ageLabel: ageLabel, freshState: freshState, freshText: freshText, worst: worst };
});
