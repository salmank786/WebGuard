// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* Website Integrity Monitor: local, read-only SHA-256 baseline comparisons. */
(function(){
'use strict';
const $=id=>document.getElementById(id); if(!$('integrityPanel'))return;
let lastChanges=[];
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function status(message,kind){const n=$('imStatus');n.textContent=message;n.className='im-status'+(kind?' '+kind:'')}
async function api(path,body){const r=await fetch(path,{method:body?'POST':'GET',headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined});const d=await r.json();if(!r.ok)throw new Error(d.error||'Request failed');return d}
function renderChanges(changes){lastChanges=changes||[];$('imChanges').textContent=lastChanges.length;$('imHigh').textContent=lastChanges.filter(x=>x.risk==='high').length;const rows=$('imRows');rows.replaceChildren();if(!lastChanges.length){rows.innerHTML='<tr><td colspan="4">No changes detected in this comparison.</td></tr>';return}rows.innerHTML=lastChanges.map(c=>`<tr><td>${esc(c.path)}</td><td>${esc(c.change)}</td><td><span class="im-pill im-${esc(c.risk)}">${esc(c.risk.toUpperCase())}</span></td><td><small>Before: ${esc(c.before?.sha256||'—')}<br>Current: ${esc(c.current?.sha256||'—')}</small></td></tr>`).join('')}
async function refresh(){try{const d=await api('/api/integrity/status');$('imAssets').textContent=d.baseline_files||0;$('imBaselineTime').textContent=d.baseline_utc?new Date(d.baseline_utc).toLocaleString():'Not set';$('imScan').disabled=!d.configured;if(d.root)$('imPath').value=d.root;const h=$('imHistory');h.innerHTML=d.recent_runs.length?d.recent_runs.map(x=>`<tr><td>${esc(x.scanned_utc)}</td><td>${x.file_count}</td><td>${x.changes.length}</td><td>${x.skipped}</td></tr>`).join(''):'<tr><td colspan="4">No scan history yet.</td></tr>';if(d.recent_runs.length)renderChanges(d.recent_runs[0].changes);else{$('imChanges').textContent='—';$('imHigh').textContent='—';renderChanges([])}}catch(e){status(e.message,'err')}}
$('imBaseline').addEventListener('click',async()=>{const path=$('imPath').value.trim();if(!path)return status('Enter a local website directory path first.','err');if(!confirm('Create a new trusted baseline for this directory? This replaces the previous baseline. Continue only if this folder is in a known-clean state.'))return;try{const d=await api('/api/integrity/baseline',{path,confirmed:true});status(`Baseline created: ${d.files.toLocaleString()} files · ${d.skipped} skipped${d.truncated?' · file limit reached':''}.`,'ok');await refresh()}catch(e){status(e.message,'err')}});
$('imScan').addEventListener('click',async()=>{try{status('Calculating SHA-256 hashes and comparing with the trusted baseline…');const d=await api('/api/integrity/scan',{});renderChanges(d.changes);status(`Comparison complete: ${d.summary.total} change(s) · ${d.summary.high} high · ${d.summary.medium} medium · ${d.summary.low} low.`,'ok');await refresh()}catch(e){status(e.message,'err')}});
$('imRefresh').addEventListener('click',refresh);
document.querySelectorAll('.wg-tab[data-tab="integrity"]').forEach(b=>b.addEventListener('click',refresh));
refresh();
})();
