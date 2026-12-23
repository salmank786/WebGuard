// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard: attacker profiles, attacker networks and the Investigation source self-test.
   Talks only to /api/attacker-profile/* and /api/investigation/selftest. All server text is inserted with textContent
   or createElement (never innerHTML), so log content and lookup results cannot inject markup. */
(function(){
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(text!=null)n.textContent=text;return n};
async function api(path,opt){const r=await fetch(path,opt);const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Request failed');return d}
const post=(path,body)=>api(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body||{})});
const when=t=>new Date(t*1000).toLocaleString();
const LOOKUP_WARNING='This sends the IP address to public lookup services (Cloudflare DNS-over-HTTPS, Team Cymru, rdap.org and the location provider). The IP itself is not contacted. Continue?';

/* ---------------------------------------------------------------- attacker profile */
function chips(box,items,cls){items.forEach(t=>box.append(el('span','prof-chip'+(cls?' '+cls:''),t)))}
function renderProfile(d){
 const box=$('atkProfile');if(!box)return;box.replaceChildren();box.classList.remove('hidden');
 const s=d.summary;
 const head=el('div','prof-head');head.append(el('h3',null,'Attacker '+s.ip));
 const close=el('button','secondary iq-btn','Close');close.type='button';close.onclick=()=>box.classList.add('hidden');head.append(close);box.append(head);
 const c=el('div','prof-chips');
 chips(c,[s.requests+' request(s)','first seen '+when(s.first_ts),'last seen '+when(s.last_ts)]);
 chips(c,Object.entries(s.types).map(([k,v])=>k+' ×'+v));
 chips(c,Object.entries(s.statuses).map(([k,v])=>'HTTP '+k+' ×'+v));
 if(s.payload_got_2xx)chips(c,['an attack payload got a normal response (HTTP 2xx): not proof it worked, check the closer-look list'],'warn');
 box.append(c);
 if(s.paths.length)box.append(el('div','prof-small','Paths: '+s.paths.join('  ·  ')));
 const n=d.network;
 if(n&&n.resolved){
  const g=el('dl','prof-grid');
  const countryNode=(code,name,extra)=>{const sp=el('span');const f=WGFlag.el(code,name);if(f){sp.append(f);sp.append(document.createTextNode(' '))}sp.append(document.createTextNode([name||code,extra].filter(Boolean).join(' · ')));return sp};
  const row=(k,v)=>{if(v==null||v===''||(Array.isArray(v)&&!v.length))return;const dd=el('dd');if(v instanceof Node)dd.append(v);else dd.textContent=Array.isArray(v)?v.join(', '):String(v);g.append(el('dt',null,k),dd)};
  row('Network owner',n.as_name||n.network_name);row('ASN','AS'+n.asn);row('Prefix',n.prefix);row('Registered country',n.country?countryNode(n.country,null,'registry of the IP block'):null);
  row('Hosting or cloud network',n.shared_infrastructure);row('Reverse DNS',n.ptr&&n.ptr.length?n.ptr:null);
  row('Approximate location',n.location&&(n.location.country||n.location.city)?countryNode(n.location.country_code,n.location.country,n.location.city):null);
  row('Looked up',n.looked_up_utc);box.append(g);
  if(n.feed_match)box.append(el('div','prof-box','This IP matches an entry in the threat feed. Shared or reused addresses can cause false matches; verify before acting.'));
 }else if(n){
  box.append(el('div','prof-small','The last lookup returned no network data'+(n.errors&&n.errors.length?': '+n.errors.join('; '):'')+'. That is a failed lookup, not proof there is nothing to find.'));
 }else{
  box.append(el('div','prof-small','No network lookup yet for this IP.'));
 }
 if(d.shared_network){
  const sh=d.shared_network;const b=el('div','prof-box');
  b.append(el('b',null,sh.ips.length+' of the observed attackers share this network (AS'+sh.asn+(sh.as_name?' '+sh.as_name:'')+'). '));
  b.append(document.createTextNode('Together they sent: '+(sh.types.join(', ')||'attack-like requests')+'. '+(sh.provider?'This is a hosting or cloud network ('+sh.provider+'), so many unrelated customers share it. ':'')+'A shared network is a lead, not proof of one actor.'));
  const ips=el('div','net-ips');sh.ips.forEach(i=>ips.append(ipButton(i.ip,i.ip+' ('+i.requests+')')));b.append(ips);box.append(b);
 }
 const acts=el('div','prof-actions');
 const btn=el('button','secondary iq-btn',n?'Look up again':'Look up network owner');btn.type='button';
 btn.onclick=async()=>{if(!confirm(LOOKUP_WARNING))return;btn.disabled=true;btn.textContent='Looking up…';
  try{renderProfile(await post('/api/attacker-profile/investigate',{ip:s.ip}));loadGroups()}catch(e){btn.disabled=false;btn.textContent='Look up network owner';box.append(el('div','prof-box','Lookup failed: '+e.message))}};
 acts.append(btn);
 if(d.case_id){const a=el('a',null,'Open saved case report');a.href='/api/investigation/cases/'+encodeURIComponent(d.case_id)+'/report?format=html';a.target='_blank';a.rel='noopener';acts.append(a)}
 box.append(acts,el('div','prof-small',d.note));
}
function ipButton(ip,label){const b=el('button','atk-ip',label||ip);b.type='button';b.dataset.ip=ip;return b}
async function openProfile(ip){
 const box=$('atkProfile');if(!box)return;
 try{const d=await api('/api/attacker-profile?ip='+encodeURIComponent(ip));renderProfile(d);box.scrollIntoView({block:'nearest',behavior:'smooth'})}
 catch(e){box.replaceChildren(el('div','prof-box','Profile unavailable: '+e.message));box.classList.remove('hidden')}
}
document.addEventListener('click',ev=>{const b=ev.target.closest('[data-ip]');if(b&&b.dataset.ip&&b.closest('#atkFeed,#atkTop,#atkLook,#netOut,#atkProfile'))openProfile(b.dataset.ip)});

/* ---------------------------------------------------------------- attacker networks */
function renderGroups(d){
 const out=$('netOut');if(!out)return;out.replaceChildren();
 $('netStatus').textContent=d.attackers?d.resolved+' of '+d.attackers+' attacker IP(s) have network data'+(d.unresolved?'; '+d.unresolved+' have none yet (not looked up, or the lookup failed).':'.'):'No attack events held in memory yet.';
 d.groups.forEach(g=>{
  const box=el('div','net-group'+(g.shared?' shared':''));const t=el('div','net-title');
  {const f=WGFlag.el(g.country,g.country);if(f)t.append(f)}
  t.append(el('span',null,'AS'+g.asn+(g.as_name?' · '+g.as_name:'')+(g.country?' · '+g.country:'')));
  chips(t,[g.ips.length+' IP(s)',g.requests+' request(s)']);
  if(g.provider)chips(t,['hosting/cloud: '+g.provider],'warn');
  if(g.shared)chips(t,['shared network'],'warn');
  box.append(t);
  const ips=el('div','net-ips');g.ips.forEach(i=>ips.append(ipButton(i.ip,i.ip+' ('+i.requests+')')));box.append(ips);
  if(g.types.length)box.append(el('div','prof-small','Types: '+g.types.join(', ')+(g.prefixes.length?'  ·  prefix '+g.prefixes.join(', '):'')));
  out.append(box);
 });
 if(!d.groups.length&&d.attackers)out.append(el('div','prof-small','No network records yet. Use the button above, or open an IP profile and look it up.'));
 if(d.groups.length)out.append(el('div','prof-small',d.note));
}
async function loadGroups(){if(!$('netOut'))return;try{renderGroups(await api('/api/attacker-profile/groups'))}catch(e){$('netStatus').textContent='Networks unavailable: '+e.message}}
if($('netLookup')){
 $('netLookup').onclick=async()=>{
  if(!confirm('Look up the networks of up to 12 of the busiest attacker IPs that have no record yet? '+LOOKUP_WARNING.replace('This sends the IP address','This sends those IP addresses')))return;
  const b=$('netLookup');b.disabled=true;$('netStatus').textContent='Looking up networks (this can take up to a minute)…';
  try{const d=await post('/api/attacker-profile/networks',{});renderGroups(d);$('netStatus').textContent+=' Looked up '+d.looked_up+' just now'+(d.remaining?'; '+d.remaining+' remaining, press the button again.':'.')}
  catch(e){$('netStatus').textContent='Lookup failed: '+e.message}finally{b.disabled=false}};
 loadGroups();setInterval(loadGroups,30000);
}

/* ---------------------------------------------------------------- source self-test */
const STATE={working:'Working',rate_limited:'Rate limited',failed:'Failed',unexpected_reply:'Unexpected reply'};
if($('invSelftest')){
 $('invSelftest').onclick=async()=>{
  const b=$('invSelftest'),st=$('invSelftestStatus'),out=$('invSelftestOut');b.disabled=true;st.textContent='Testing each source… this can take up to 30 seconds.';out.replaceChildren();
  try{
   const d=await post('/api/investigation/selftest',{});
   const tbl=el('table'),thead=el('thead'),hr=el('tr');['Source','Result','Time','Detail'].forEach(h=>hr.append(el('th',null,h)));thead.append(hr);tbl.append(thead);
   const tb=el('tbody');d.results.forEach(r=>{const tr=el('tr');const pill=el('span','st-pill st-'+r.status,STATE[r.status]||r.status);const c2=el('td');c2.append(pill);
    tr.append(el('td',null,r.label),c2,el('td',null,r.ms+' ms'),el('td',null,r.detail));tb.append(tr)});tbl.append(tb);
   const wrap=el('div','tablewrap');wrap.append(tbl);out.append(wrap);
   const s=d.summary;st.textContent=s.working+' working · '+s.rate_limited+' rate limited · '+s.failed+' failed · '+s.unexpected_reply+' unexpected reply · checked '+d.checked_utc;
  }catch(e){st.textContent='Self-test could not run: '+e.message}finally{b.disabled=false}};
}
})();
