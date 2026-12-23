// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard IDS/IPS: read-only IDS display plus explicitly confirmed manual firewall actions. */
(()=>{
 'use strict';
 const $=id=>document.getElementById(id);
 const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 const cell=(v)=>`<td>${esc(v)}</td>`;
 const when=ts=>{try{return new Date(Number(ts)*1000).toISOString().replace('T',' ').replace('Z','')}catch(_){return '—'}};
 function rows(id,items,empty,build){const n=$(id);if(!n)return;n.innerHTML=items.length?items.map(build).join(''):`<tr><td colspan="${id==='idsEvents'?7:(id==='idsTopSources'?6:6)}">${esc(empty)}</td></tr>`;}
 async function api(url,opts){const r=await fetch(url,{cache:'no-store',...(opts||{})});const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||`Request failed (${r.status})`);return d;}
 function render(d){const ids=d.ids||{},ips=d.ips||{};
  $('idsState').textContent=ids.state||'NO DATA';$('idsCount').textContent=ids.state==='ACTIVE'?String(ids.event_count??0):'—';$('idsSources').textContent=ids.state==='ACTIVE'?String(ids.unique_ips_hour??0):'—';$('ipsState').textContent=ips.state||'UNAVAILABLE';
  const src=ids.sources||[];$('idsSourceState').textContent=ids.state==='ACTIVE'?`${src.length} configured source status record(s). Detection is based on parsed access-log records.`:ids.state==='UNAVAILABLE'?'UNAVAILABLE — access-log watcher is enabled but no readable source is available.':'NO DATA — enable the access-log watcher and configure a readable log file in Live Attacks.';
  const cats=ids.by_type||[];$('idsCategories').innerHTML=cats.length?cats.map(x=>`<span class="ids-chip">${esc(x.label||x.type)} <b>${esc(x.count)}</b></span>`).join(''):'<p class="dt-empty">NO DATA — no detection categories observed in the current event window.</p>';
  $('ipsReadiness').textContent=ips.state==='READY'?'READY — Windows Defender Firewall is available and WebGuard is running elevated. Actions remain manual and require confirmation.':ips.state==='ELEVATION REQUIRED'?'ELEVATION REQUIRED — restart WebGuard from an Administrator terminal to apply firewall rules.':'UNAVAILABLE — Windows Defender Firewall integration is not supported on this host.';
  $('ipsBlockBtn').disabled=ips.state!=='READY';$('ipsUnblockBtn').disabled=ips.state!=='READY';
  const events=ids.events||[];rows('idsEvents',events,'NO DATA — configure a readable access-log source in Live Attacks.',e=>`<tr>${cell(when(e.ts))}${cell(e.ip)}${cell(e.site)}${cell((e.types||[]).join(', '))}${cell(String(e.severity||'').toUpperCase())}${cell(e.status)}${cell(e.path)}</tr>`);
  (function(){const m={};events.forEach(e=>{if(!e.ip)return;const g=m[e.ip]||(m[e.ip]={ip:e.ip,n:0,t:{},sev:0,ts:0});g.n++;(e.types||[]).forEach(t=>g.t[t]=(g.t[t]||0)+1);const s={low:1,medium:2,high:3,critical:4}[String(e.severity||'').toLowerCase()]||0;if(s>g.sev)g.sev=s;if(Number(e.ts)>g.ts)g.ts=Number(e.ts);});
   const top=Object.values(m).sort((x,y)=>y.n-x.n).slice(0,8),names=['—','LOW','MEDIUM','HIGH','CRITICAL'],ready=ips.state==='READY';
   rows('idsTopSources',top,'NO DATA — no events to group yet.',g=>{const t=Object.keys(g.t).sort((x,y)=>g.t[y]-g.t[x])[0]||'—';return `<tr>${cell(g.ip)}${cell(g.n)}${cell(t)}${cell(names[g.sev])}${cell(when(g.ts))}<td><button type="button" class="ids-pick" data-ip="${esc(g.ip)}"${ready?'':' disabled title="IPS is not ready on this host"'}>Block…</button></td></tr>`;});})();
  const actions=ips.actions||[];rows('ipsAudit',actions,'NO DATA — no WebGuard IPS actions recorded.',a=>`<tr>${cell(a.created_utc)}${cell(a.ip)}${cell(a.action)}${cell(a.result)}${cell(a.actor)}${cell(a.rule_name)}</tr>`);
  $('idsIpsStatus').textContent=`Updated ${new Date().toLocaleTimeString()} · IDS source: ${ids.source||'unknown'} · IPS mode: ${ips.mode||'unknown'} · Automatic blocking: disabled.`;
 }
 document.addEventListener('click',e=>{const b=e.target.closest('.ids-pick');if(!b)return;const f=$('ipsIp');if(f){f.value=b.dataset.ip;f.scrollIntoView({block:'center'});f.focus();}});
 async function refresh(){try{render(await api('/api/security/ids-ips'));}catch(e){$('idsIpsStatus').textContent='UNAVAILABLE — '+e.message;}}
 async function act(action){const ip=$('ipsIp').value.trim();if(!ip){$('idsIpsStatus').textContent='Enter a public IP address first.';return;}
  const verb=action==='block'?'BLOCK':'REMOVE THE WEBGUARD BLOCK FOR';
  if(!window.confirm(`${verb} ${ip}?\n\nThis changes Windows Defender Firewall on this computer. Only proceed if you are authorised and have verified the IP. The action will be recorded.`))return;
  try{const d=await api(`/api/security/ips/${action}`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip,confirm:true})});$('idsIpsStatus').textContent=`${d.state}: ${d.ip} · Firewall rule ${d.rule}`;await refresh();}
  catch(e){$('idsIpsStatus').textContent='ACTION NOT APPLIED — '+e.message;}
 }
 $('ipsActionForm')?.addEventListener('submit',e=>{e.preventDefault();act('block')});$('ipsUnblockBtn')?.addEventListener('click',()=>act('unblock'));$('idsIpsRefresh')?.addEventListener('click',refresh);
 refresh();setInterval(()=>{if(!document.hidden)refresh()},15000);
})();
