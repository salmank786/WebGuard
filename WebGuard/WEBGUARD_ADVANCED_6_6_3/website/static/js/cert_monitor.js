// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 4.4.0 - Advanced SSL Certificate Monitoring Centre (front end).
   Shows the saved inventory, TLS 1.2/1.3 status, a risk timeline, renewal notices and certificate comparison.
   All text is inserted with textContent. Nothing is simulated: every value comes from /api/certificate-monitor. */
(()=>{'use strict';const $=id=>document.getElementById(id);let targets=[],selected=null;
async function api(url,opts={}){const r=await fetch(url,{headers:{'Content-Type':'application/json'},...opts});const d=await r.json();if(!r.ok)throw Error(d.error||'Request failed');return d}
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e}
const fmtDate=v=>v?new Date(v).toLocaleDateString(undefined,{day:'numeric',month:'short',year:'numeric'}):'—';
const fmtTime=v=>v?new Date(v).toLocaleString():'Pending';
const host=u=>String(u||'').replace(/^https:\/\//,'').replace(/:443$/,'');
function gradeChip(g){return el('span','cm-grade cm-g-'+String(g||'x').toLowerCase(),g||'—')}
function expiryBar(days){const w=el('div','cm-exp');const bar=el('i');const d=Number(days);const pct=isNaN(d)?0:Math.max(0,Math.min(100,d/90*100));bar.style.width=pct+'%';bar.className=d<=7?'bad':d<=30?'warn':'ok';w.append(bar);const t=el('span','cm-exp-t',isNaN(d)?'—':(d<0?'Expired':d+' days'));const box=el('div','cm-exp-box');box.append(w,t);return box}
function tlsChips(t){const p=t.latest&&t.latest.protocol_comparison||{};const box=el('div','cm-tls');['TLS 1.2','TLS 1.3'].forEach(k=>{const on=p[k]&&p[k].supported;const c=el('span','cm-chip '+(p[k]?(on?'ok':'off'):'na'),k.replace('TLS ','')+(p[k]?(on?' ✓':' ✕'):' ?'));c.title=p[k]?(on?'Handshake succeeded ('+(p[k].cipher||'')+')':'Handshake not negotiated: '+(p[k].reason||'')):'Not probed yet';box.append(c)});return box}
function spark(points){const W=110,H=30,svgNS='http://www.w3.org/2000/svg';const s=document.createElementNS(svgNS,'svg');s.setAttribute('viewBox',`0 0 ${W} ${H}`);s.setAttribute('class','cm-spark');s.setAttribute('role','img');s.setAttribute('aria-label','Risk score over time');if(!points||points.length<2){const t=document.createElementNS(svgNS,'text');t.setAttribute('x',4);t.setAttribute('y',19);t.textContent='1 reading';s.append(t);return s}
const max=Math.max(20,...points.map(p=>p.risk_score||0));const pts=points.map((p,i)=>[i/(points.length-1)*(W-6)+3,H-4-((p.risk_score||0)/max)*(H-8)]);const pl=document.createElementNS(svgNS,'polyline');pl.setAttribute('points',pts.map(x=>x.join(',')).join(' '));s.append(pl);return s}
function banner(alerts){const b=$('certCriticalBanner');if(!b)return;const crit=alerts.filter(a=>a.severity==='critical');b.replaceChildren();if(!crit.length){b.classList.add('hidden');return}b.classList.remove('hidden');b.append(el('strong',null,'Critical certificates: '+crit.length));const ul=el('ul');crit.slice(0,5).forEach(a=>ul.append(el('li',null,host(a.url)+' · '+a.message)));b.append(ul);const go=el('button','secondary','Open Certificate Monitoring Centre');go.dataset.go='certificatePanel';b.append(go)}
function render(d){targets=d.targets||[];const alerts=d.alerts||[],renewals=d.renewals||[];
$('certMonCount').textContent=targets.length;$('certMonAlerts').textContent=alerts.length;$('certMonExpired').textContent=targets.filter(t=>t.days_remaining!=null&&Number(t.days_remaining)<=7).length;$('certMonChanges').textContent=targets.filter(t=>t.latest?.change?.fingerprint_changed||t.latest?.change?.issuer_changed).length;
banner(alerts);
const box=$('certMonitorAlerts');box.replaceChildren();
alerts.forEach(a=>{const e=el('div','cert-monitor-alert '+a.severity);e.append(el('b',null,a.severity.toUpperCase()),document.createTextNode(' · '+a.message+' · '+host(a.url)));box.append(e)});
renewals.forEach(r=>{const e=el('div','cert-monitor-alert cm-renewal '+r.kind);e.append(el('b',null,r.kind==='renewed'?'RENEWED':'RENEWAL DUE'),document.createTextNode(' · '+host(r.url)+' · '+r.message));box.append(e)});
const body=$('certMonitorRows');body.replaceChildren();
if(!targets.length){const tr=el('tr'),td=el('td',null,'No monitored domains yet.');td.colSpan=8;tr.append(td);body.append(tr);return}
targets.forEach(t=>{const tr=el('tr',selected===t.id?'cm-sel':'');
const c1=el('td');const name=el('strong',null,host(t.url));c1.append(name);if(t.last_error){const er=el('div','cm-err','Last check failed: '+t.last_error);c1.append(er)}tr.append(c1);
tr.append(el('td',null,t.issuer||'—'));
const c3=el('td');c3.append(expiryBar(t.days_remaining),el('small','muted',fmtDate(t.not_after)));tr.append(c3);
const c4=el('td');c4.append(tlsChips(t),el('small','muted',t.tls_version||'—'));tr.append(c4);
const c5=el('td');c5.append(gradeChip(t.grade),el('small','muted',(t.risk_score??'—')+'/100'));tr.append(c5);
const c6=el('td');c6.className='cm-trend';c6.dataset.id=t.id;tr.append(c6);
tr.append(el('td',null,fmtTime(t.checked)));
const act=el('td');const det=el('button','secondary','Details');det.onclick=()=>showDetails(t.id);const del=el('button','secondary','Remove');del.onclick=async()=>{if(!confirm('Remove this monitored domain and its local history?'))return;try{await api('/api/certificate-monitor/'+t.id,{method:'DELETE'});if(selected===t.id){selected=null;$('certMonitorHistory').replaceChildren()}await refresh()}catch(e){$('certMonitorStatus').textContent=e.message}};act.append(det,del);tr.append(act);body.append(tr);
api('/api/certificate-monitor/'+t.id+'/timeline').then(x=>{const cell=body.querySelector('.cm-trend[data-id="'+t.id+'"]');if(cell)cell.replaceChildren(spark(x.points))}).catch(()=>{})});}
function bigTimeline(points,events){const W=640,H=170,P=30,ns='http://www.w3.org/2000/svg';const s=document.createElementNS(ns,'svg');s.setAttribute('viewBox',`0 0 ${W} ${H}`);s.setAttribute('class','cm-tl');s.setAttribute('role','img');s.setAttribute('aria-label','Certificate risk timeline');
const mk=(n,a,t)=>{const e=document.createElementNS(ns,n);Object.entries(a).forEach(([k,v])=>e.setAttribute(k,v));if(t!==undefined)e.textContent=t;return e};
[[0,'A'],[10,'B'],[25,'C'],[50,'D']].forEach(([v,l])=>{const y=H-P-(v/60)*(H-2*P);s.append(mk('line',{x1:P,x2:W-10,y1:y,y2:y,class:'grid'}),mk('text',{x:6,y:y+4,class:'ax'},l))});
if(!points.length)return s;const n=points.length;const X=i=>n===1?W/2:P+i/(n-1)*(W-P-14);const Y=v=>H-P-Math.min(60,v||0)/60*(H-2*P);
if(n>1)s.append(mk('polyline',{points:points.map((p,i)=>X(i)+','+Y(p.risk_score)).join(' '),class:'line'}));
const idx=new Map(points.map((p,i)=>[p.checked,i]));
points.forEach((p,i)=>{const c=mk('circle',{cx:X(i),cy:Y(p.risk_score),r:4,class:'pt g-'+String(p.grade||'x').toLowerCase()});c.append(mk('title',{},fmtTime(p.checked)+' · grade '+p.grade+' · risk '+p.risk_score+' · '+p.days_remaining+' days left'));s.append(c)});
events.filter(e=>e.kind!=='first'&&idx.has(e.at)).forEach(e=>{const i=idx.get(e.at);s.append(mk('line',{x1:X(i),x2:X(i),y1:8,y2:H-P,class:'ev ev-'+e.kind}))});
s.append(mk('text',{x:P,y:H-8,class:'ax'},fmtDate(points[0].checked)),mk('text',{x:W-10,y:H-8,class:'ax','text-anchor':'end'},fmtDate(points[n-1].checked)));return s}
async function showDetails(id){selected=id;const t=targets.find(x=>x.id===id);const box=$('certMonitorHistory');box.replaceChildren(el('p','muted','Loading details…'));
try{const [tl,cmp,hist]=await Promise.all([api('/api/certificate-monitor/'+id+'/timeline'),api('/api/certificate-monitor/'+id+'/compare'),api('/api/certificate-monitor/'+id+'/history')]);box.replaceChildren();
const wrap=el('div','cm-detail');wrap.append(el('h3',null,'Details · '+host(t?t.url:'')));
const probes=(t&&t.latest&&t.latest.protocol_comparison)||{};const cards=el('div','cm-proto');['TLS 1.2','TLS 1.3'].forEach(k=>{const p=probes[k];const c=el('div','cm-pc '+(p?(p.supported?'ok':'off'):'na'));c.append(el('strong',null,k),el('span',null,p?(p.supported?'Supported':'Not negotiated'):'Not probed'),el('small','muted',p?(p.supported?(p.cipher||''):(p.reason||'')):'Run a new check'));cards.append(c)});
const tip=el('p','muted cm-note','TLS 1.2 and 1.3 support is inferred from separate version-pinned handshakes made from this computer. TLS 1.3 is preferred; TLS 1.2 is acceptable with strong ciphers; older versions should be off.');wrap.append(cards,tip);
wrap.append(el('h4',null,'Risk timeline'));wrap.append(bigTimeline(tl.points,tl.events));
const legend=el('p','muted cm-note','Lower is better (A = 0 risk points). Vertical lines mark certificate changes and renewals.');wrap.append(legend);
const evs=el('ul','cm-events');if(tl.events.length)tl.events.slice().reverse().forEach(e=>{const li=el('li','ev-'+e.kind);li.append(el('b',null,fmtTime(e.at)),document.createTextNode(' · '+e.text));evs.append(li)});else evs.append(el('li',null,'No events yet.'));wrap.append(evs);
wrap.append(el('h4',null,'Certificate comparison (newest vs previous certificate)'));
if(!cmp.available)wrap.append(el('p','muted',cmp.reason));else{const tb=el('table','cm-cmp');const th=el('thead');const hr=el('tr');['Field','Previous','Current'].forEach(h=>hr.append(el('th',null,h)));th.append(hr);tb.append(th);const bd=el('tbody');cmp.fields.forEach(f=>{const tr=el('tr',f.changed?'chg':'');tr.append(el('td',null,f.label),el('td',null,f.old??'—'),el('td',null,f.new??'—'));bd.append(tr)});tb.append(bd);const tw=el('div','tablewrap');tw.append(tb);wrap.append(tw)}
wrap.append(el('h4',null,'Reading history'));const ht=el('table');const hh=el('thead');const hrr=el('tr');['Checked','Fingerprint','Issuer','Expiry','Days','TLS','Grade','Risk'].forEach(h=>hrr.append(el('th',null,h)));hh.append(hrr);ht.append(hh);const hb=el('tbody');hist.history.slice(0,25).forEach(x=>{const tr=el('tr');[fmtTime(x.checked),(x.fingerprint||'').slice(0,23)+'…',x.issuer,fmtDate(x.not_after),x.days_remaining,x.tls_version,x.grade,(x.risk_score??'—')+'/100'].forEach(v=>tr.append(el('td',null,v??'—')));hb.append(tr)});ht.append(hb);const htw=el('div','tablewrap');htw.append(ht);wrap.append(htw);box.append(wrap);box.scrollIntoView({behavior:'smooth',block:'nearest'})}catch(e){box.replaceChildren(el('p','muted',e.message))}}
async function refresh(){try{render(await api('/api/certificate-monitor'));$('certMonitorStatus').textContent='Monitoring inventory refreshed · '+new Date().toLocaleTimeString()}catch(e){$('certMonitorStatus').textContent='Monitoring unavailable: '+e.message}}
$('certMonitorAdd').addEventListener('click',async()=>{const url=$('certMonitorUrl').value.trim();if(!url){$('certMonitorStatus').textContent='Enter an HTTPS domain.';return}if(!$('certMonitorAuthorized').checked){$('certMonitorStatus').textContent='Please confirm authorisation first.';return}const btn=$('certMonitorAdd');btn.disabled=true;$('certMonitorStatus').textContent='Performing initial certificate and TLS protocol checks…';try{await api('/api/certificate-monitor',{method:'POST',body:JSON.stringify({url,interval_minutes:Number($('certMonitorInterval').value),authorized:true})});$('certMonitorUrl').value='';await refresh();$('certMonitorStatus').textContent='Domain added and initial assessment saved. Automatic checks run while WebGuard is open.'}catch(e){$('certMonitorStatus').textContent=e.message}finally{btn.disabled=false}});
refresh();setInterval(refresh,60000);
})();
