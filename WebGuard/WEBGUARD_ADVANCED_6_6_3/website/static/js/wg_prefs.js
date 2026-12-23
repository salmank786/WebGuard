// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.17: display preferences. Loaded FIRST. Stored in this browser only (localStorage).
   "Reduce motion": when on, every script that asks (prefers-reduced-motion: reduce) is told yes, and CSS animations are switched off.
   When off, the device's own setting still applies. The chart refresh interval is 5, 10 or 30 seconds (default 10). */
(function () {
  'use strict';
  var real = window.matchMedia ? window.matchMedia.bind(window) : null;
  function get(k, d) { try { var v = localStorage.getItem(k); return v == null ? d : v; } catch (e) { return d; } }
  function set(k, v) { try { localStorage.setItem(k, v); } catch (e) { } }
  function reduced() { return get('wgMotion', '') === 'reduced'; }
  function fake(q) { return { matches: true, media: String(q), onchange: null, addEventListener: function () { }, removeEventListener: function () { }, addListener: function () { }, removeListener: function () { }, dispatchEvent: function () { return false; } }; }
  if (real) window.matchMedia = function (q) { return reduced() && /prefers-reduced-motion\s*:\s*reduce/.test(String(q)) ? fake(q) : real(q); };
  if (reduced()) document.documentElement.setAttribute('data-motion', 'reduced');
  window.WGPrefs = {
    get: get, set: set, reduced: reduced,
    systemReduced: function () { return !!(real && real('(prefers-reduced-motion: reduce)').matches); },
    trendSeconds: function () { var n = parseInt(get('wgTrendSec', '10'), 10); return [5, 10, 30].indexOf(n) >= 0 ? n : 10; }
  };
})();
