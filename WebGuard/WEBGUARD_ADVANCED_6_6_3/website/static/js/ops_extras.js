// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.9 extras: attack heatmap, setup checklist, incident handover note.
   Read-only: only GET requests to existing/new read-only endpoints. Shows real data or an honest empty state; nothing is simulated.
   Text is always inserted with textContent (never innerHTML) so log-derived values cannot inject markup. */
(function(){
const $=id=>document.getElementById(id);
const el=(t,c,x)=>{const n=document.createElement(t);if(c)n.className=c;if(x!=null)n.textContent=x;return n};
const getJson=async u=>{const r=await fetch(u,{cache:'no-store'});if(!r.ok)throw new Error('HTTP '+r.status);return r.json()};
const pad=n=>String(n).padStart(2,'0');

/* ---------------- 1. Attack heatmap ---------------- */
async function loadHeatmap(){
 const body=$('hmBody'),note=$('hmNote');if(!body)return;
 try{
  const d=await getJson('/api/attack-heatmap?days='+encodeURIComponent($('hmDays').value));
  body.replaceChildren();
  if(!d.enabled&&!d.total){body.append(el('p','muted','The log watcher is not running, so no attack events are being recorded. Connect an access log under Live Attacks to fill this heatmap.'));note.textContent=d.note||'';return}
  if(!d.total){body.append(el('p','muted','No attack-like requests were recorded in this period.'));note.textContent=d.note||'';return}
  if(d.peak)body.append(el('p','ox-peak','Busiest hour: '+d.peak.day+', '+pad(d.peak.hour)+':00–'+pad(d.peak.hour)+':59 UTC ('+d.peak.count+' event'+(d.peak.count===1?'':'s')+'). Total in period: '+d.total+'.'));
  const wrap=el('div','ox-hm'),tb=el('table');
  const head=el('tr');head.append(el('th'));
  for(let h=0;h<24;h++)head.append(el('th',null,h%3===0?pad(h):''));
  tb.append(head);
  d.days.forEach((label,di)=>{
   const tr=el('tr');tr.append(el('th','ox-day',label));
   d.grid[di].forEach((n,h)=>{
    const td=el('td',n?'on':'');
    if(n)td.style.opacity=String(Math.max(.22,n/d.max));
    td.title=label+' · '+pad(h)+':00–'+pad(h)+':59 UTC · '+n+' event'+(n===1?'':'s');
    tr.append(td)});
   tb.append(tr)});
  wrap.append(tb);body.append(wrap);
  const lg=el('div','ox-legend');lg.append(el('span',null,'Fewer'),el('i'),el('span',null,'More (up to '+d.max+' in one hour)'));body.append(lg);
  note.textContent=d.note||'';
 }catch(e){body.replaceChildren(el('p','muted','Heatmap unavailable: '+e.message))}
}
if($('hmRefresh')){$('hmRefresh').onclick=loadHeatmap;$('hmDays').onchange=loadHeatmap;loadHeatmap();setInterval(loadHeatmap,60000)}

/* ---------------- 2. Setup checklist ---------------- */
const goTab=(tab,id)=>{const b=document.querySelector('.wg-tab[data-tab="'+tab+'"]');if(b)b.click();setTimeout(()=>{const t=$(id);if(t)t.scrollIntoView({behavior:'smooth',block:'start'})},150)};
async function loadChecklist(){
 const list=$('ckList');if(!list)return;
 const checks=[
  {t:'Connect a log source',d:'Lets WebGuard record attack-like requests from your own access logs.',tab:'attacks',id:'atkPanel',
   test:async()=>{const d=await getJson('/api/attack-logs/live');return !!(d.enabled&&(d.sources||[]).length)}},
  {t:'Add a website monitor',d:'Tracks uptime, response time, certificate expiry, DNS and security headers.',tab:'sites',id:'monitorPanel',
   test:async()=>{const d=await getJson('/api/monitor/overview');return (d.targets||[]).length>0}},
  {t:'Run a first website scan',d:'Maps pages and flags review items on a site you are authorised to test.',tab:'scanner',id:'scannerPanel',
   test:async()=>{const d=await getJson('/api/history');return (d.scans||[]).length>0}}];
 const res=await Promise.all(checks.map(async c=>{try{return {c,ok:await c.test(),err:null}}catch(e){return {c,ok:false,err:e.message}}}));
 list.replaceChildren();
 res.forEach(({c,ok,err})=>{
  const row=el('div','ox-step'+(ok?' done':'')),t=el('div','ox-t');
  t.append(el('b',null,c.t),el('span',null,err?'Could not check: '+err:c.d));
  row.append(el('span','ox-mark',ok?'✓':'○'),t);
  if(!ok){const b=el('button','secondary','Open');b.type='button';b.onclick=()=>goTab(c.tab,c.id);row.append(b)}
  list.append(row)});
 const done=res.filter(r=>r.ok).length;
 $('ckSub').textContent=done===res.length?'All set up. WebGuard is collecting real data.':done+' of '+res.length+' steps complete.';
 const panel=$('setupChecklistPanel');if(panel)panel.dataset.complete=String(done===res.length);
}
loadChecklist();setInterval(loadChecklist,60000);

/* ---------------- 3. Incident handover note ---------------- */
function noteFor(i){
 const L=['INCIDENT HANDOVER NOTE','',
  'Title: '+i.title+(i.count>1?' (x'+i.count+')':''),
  'Website: '+i.site,'Source: '+i.source,
  'Priority: '+i.severity+' (triage score '+i.score+'/100)',
  'Status: '+i.status+(i.still_detected?' - still detected by its source':''),
  i.verify_result?'Fix check: '+i.verify_result.replace(/_/g,' ')+(i.verified_utc?' at '+i.verified_utc:''):null,
  i.since?'Since: '+i.since:null,'','What was observed:',i.detail||'(no detail recorded)','','Why it was scored this way:'];
 (i.reasons||[]).forEach(r=>L.push('- '+r));
 L.push('','Note: the score is a triage priority from observed evidence, not proof of compromise.','Generated (UTC): '+new Date().toISOString().replace('T',' ').slice(0,19));
 return L.filter(x=>x!==null).join('\n');
}
async function copyText(t){
 try{await navigator.clipboard.writeText(t);return true}catch(e){
  const a=document.createElement('textarea');a.value=t;a.style.cssText='position:fixed;opacity:0';document.body.append(a);a.select();
  let ok=false;try{ok=document.execCommand('copy')}catch(_){}a.remove();return ok}
}
function decorate(){
 const list=$('iqList');if(!list)return;
 list.querySelectorAll('.iq-row').forEach(row=>{
  if(row.querySelector('.ox-hn'))return;
  const keyBtn=row.querySelector('button[data-key]'),box=row.querySelector('.iq-actions');
  if(!keyBtn||!box)return;
  const b=el('button','secondary iq-btn ox-hn','Copy handover note');b.type='button';b.dataset.hnKey=keyBtn.dataset.key;box.append(b)});
}
const iq=$('iqList');
if(iq){
 new MutationObserver(decorate).observe(iq,{childList:true});decorate();
 iq.addEventListener('click',async ev=>{
  const b=ev.target.closest('button[data-hn-key]');if(!b)return;
  const old=b.textContent;b.disabled=true;b.textContent='Preparing…';
  try{
   const d=await getJson('/api/incidents/queue'),item=(d.items||[]).find(x=>x.key===b.dataset.hnKey);
   if(!item)throw new Error('item is no longer in the queue');
   b.textContent=await copyText(noteFor(item))?'Copied ✓':'Copy failed';
  }catch(e){b.textContent='Unavailable: '+e.message}
  setTimeout(()=>{b.textContent=old;b.disabled=false},2200)});
}

/* ---------------- 4. Honest empty state on the live attack map ---------------- */
function mapEmpty(){
 const map=$('atkMap'),cnt=$('atkMappedCount');if(!map||!cnt)return;
 const old=map.querySelector('.ox-mapempty'),none=(cnt.textContent||'').trim()==='0';
 if(none&&!old){const o=el('div','ox-mapempty');o.append(el('b',null,'Waiting for verified events'),el('span',null,'Attacker locations appear here only when your access logs contain attack-like requests and the source IP can be located. Nothing is simulated.'));map.append(o)}
 else if(!none&&old)old.remove();
}
if($('atkMappedCount')){mapEmpty();setInterval(mapEmpty,3000)}
})();
