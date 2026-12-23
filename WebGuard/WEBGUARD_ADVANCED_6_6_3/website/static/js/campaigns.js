// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.12 - Campaign correlator panel (OSINT on your own logs).
   Read-only: GET /api/campaigns. No lookup is triggered and no IP is contacted. Server text is inserted with textContent only. */
(function(){
const box=document.getElementById('campPanel');if(!box)return;
const el=(t,c,x)=>{const n=document.createElement(t);if(c)n.className=c;if(x!=null)n.textContent=x;return n};
const when=t=>new Date(t*1000).toLocaleString([], {dateStyle:'short',timeStyle:'short'});
const SIG={subnet:'Same network range',asn:'Same network owner',tool_ua:'Same scanning tool',same_ua:'Same user-agent',rare_path:'Same uncommon path',timing:'Active at the same time'};
const copy=async t=>{try{await navigator.clipboard.writeText(t);return true}catch(e){const a=document.createElement('textarea');a.value=t;a.style.cssText='position:fixed;opacity:0';document.body.append(a);a.select();let ok=false;try{ok=document.execCommand('copy')}catch(_){}a.remove();return ok}};
let open=null;
function card(c){
 const d=el('article','cp-card cp-'+c.confidence),h=el('div','cp-head');
 h.append(el('b',null,c.name),el('span','cp-conf',c.confidence+' confidence'),el('span','muted',c.sources.length+' sources · '+c.requests+' requests'));
 const meta=el('div','cp-chips');
 c.types.slice(0,4).forEach(t=>meta.append(el('span','prof-chip',t.label+' ×'+t.count)));
 c.countries.slice(0,3).forEach(x=>meta.append(el('span','prof-chip',x.country+' ('+x.ips+')')));
 c.asns.slice(0,3).forEach(a=>meta.append(el('span','prof-chip','AS'+a)));
 if(c.sites.length)meta.append(el('span','prof-chip','sites: '+c.sites.join(', ')));
 const ev=el('ul','cp-ev');
 c.evidence.forEach(e=>ev.append(el('li',null,(SIG[e.signal]||e.signal)+': '+e.detail+(e.pairs>1?'  ('+e.pairs+' pairs)':''))));
 const ips=el('div','cp-ips');
 c.sources.forEach(s=>{const b=el('button','secondary cp-ip',s.ip+' ×'+s.requests);b.type='button';b.title='First '+when(s.first_ts)+' · last '+when(s.last_ts)+' · open attacker profile';
  b.onclick=()=>{const t=document.querySelector('.atk-ip[data-ip="'+s.ip+'"]');if(t)t.click();else copy(s.ip)};ips.append(b)});
 const act=el('div','cp-actions');
 const bCopy=el('button','secondary iq-btn','Copy IP list');bCopy.type='button';
 bCopy.onclick=async()=>{bCopy.textContent=(await copy(c.sources.map(s=>s.ip).join('\n')))?'Copied ✓':'Copy failed';setTimeout(()=>bCopy.textContent='Copy IP list',1800)};
 const bCsv=el('a','secondary iq-btn cp-dl','Download CSV');bCsv.href='/api/campaigns?format=csv&id='+encodeURIComponent(c.id);
 const bTxt=el('a','secondary iq-btn cp-dl','Blocklist (txt)');bTxt.href='/api/campaigns?format=txt&id='+encodeURIComponent(c.id);
 const bMap=el('button','secondary iq-btn','Show on map');bMap.type='button';
 bMap.onclick=()=>{const G=window.WGAtkMap,m=G&&G.map&&G.map();if(!m||!window.L)return;
  const pts=c.sources.map(s=>G.geo(s.ip)).filter(g=>g&&g.available&&isFinite(+g.lat)&&isFinite(+g.lon)).map(g=>[+g.lat,+g.lon]);
  if(!pts.length){bMap.textContent='No located sources yet';setTimeout(()=>bMap.textContent='Show on map',1800);return}
  document.getElementById('atkMap').scrollIntoView({behavior:'smooth',block:'center'});m.flyToBounds(L.latLngBounds(pts).pad(.5),{duration:1.2,maxZoom:6})};
 act.append(bMap,bCopy,bCsv,bTxt);
 d.append(h,meta,ev,ips,act);return d}
async function load(){
 try{
  const r=await fetch('/api/campaigns',{cache:'no-store'});if(!r.ok)throw new Error('HTTP '+r.status);const d=await r.json();
  box.replaceChildren();
  const hd=el('div','soc-card-head');hd.append(el('b',null,'Campaign correlator · OSINT on your own logs'),el('span','muted',d.sources+' attacker source(s) · '+d.linked+' linked'));
  box.append(hd);
  if(!d.sources)box.append(el('p','muted','No attacker sources recorded yet. Campaigns appear when the log watcher has seen attack-like requests.'));
  else if(!d.campaigns.length)box.append(el('p','muted','No campaigns found: the observed sources share no tool, uncommon path or network evidence strong enough to group them.'));
  else d.campaigns.forEach(c=>box.append(card(c)));
  if(d.sources&&!d.lookups_cached)box.append(el('p','muted cp-hint','Tip: run “network lookup” on the busiest attackers (attacker profile) to add network-owner evidence. This view never does that by itself.'));
  box.append(el('p','muted cp-note',d.note));
 }catch(e){box.replaceChildren(el('p','muted','Campaign view unavailable: '+e.message))}
}
load();setInterval(()=>{if(!document.hidden)load()},20000);
})();
