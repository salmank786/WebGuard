// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard modern shell: tabs, overview cards with an explainable security score, and a Ctrl K command bar.
   Read-only: it only GETs /api/monitor/overview and /api/attack-logs/live, and re-uses the existing panels untouched
   (sections are shown/hidden, never moved or re-rendered, so every existing script keeps working). */
(function(){
const $=id=>document.getElementById(id);
const el=(t,c,x)=>{const n=document.createElement(t);if(c)n.className=c;if(x!=null)n.textContent=x;return n};

/* ---------------- tabs ---------------- */
const TAB_OF={commandView:'overview',commandDeck31:'overview',platformCore:'overview',wgBento:'overview',
 socOverview:'attacks',attackHeatmapPanel:'attacks',setupChecklistPanel:'overview',atkPanel:'attacks',globalOpsPanel:'attacks',idsIpsPanel:'security',
 investigationPanel:'investigate',wgSettings:'settings',apexWorkbench:'apex',attackFrameworkPanel:'attack-framework',
 threatIntelPanel:'threat',sourceIntelPanel:'threat',correlationPanel:'threat',integrityPanel:'integrity',changeWatchPanel:'changes',threatEnginePanel:'engine',lmiPanel:'live',
 incidentQueuePanel:'incidents',blockListPanel:'incidents',nemesiisPanel:'incidents',wgBlockSummary:'overview',
 monitorPanel:'sites',headerFixPanel:'sites',wgCsf:'overview',sentinelPanel:'overview',digitalTrustPanel:'overview',certificatePanel:'sites',insightsPanel:'sites',cmpPanel:'sites',chgBanner:'sites',
 scannerPanel:'scanner',livePanel:'scanner',riskAlert:'scanner',schedulePanel:'scanner',analysisPanel:'scanner',analystPanel:'scanner'};
const LABEL={overview:'Overview',attacks:'Live Attacks',security:'IDS / IPS',investigate:'Investigate',threat:'Threat Intel',integrity:'Integrity Monitor',changes:'Change Watch',engine:'Threat Engine',live:'Live',incidents:'Incidents',sites:'Sites',scanner:'Scanner',settings:'Settings',apex:'APEX Workbench','attack-framework':'ATT&CK Centre'};
const main=document.querySelector('main');
if(!main||!$('wgTabs'))return;
const items=[...main.children].map(n=>({n,tab:TAB_OF[n.id]||'overview'}));   // unmapped sections stay on Overview
let current='overview';
function tabOf(node){const top=node.closest('main > *');const it=items.find(i=>i.n===top);return it?it.tab:null}
function show(tab,opts){
 if(!LABEL[tab])tab='overview';current=tab;
 items.forEach(i=>i.n.classList.toggle('wg-hidden',i.tab!==tab));
 {const tr=$('wgAtkTrend');if(tr)tr.classList.toggle('wg-hidden',tab==='settings')}   // late-added chart panel is not in the section list above
 document.querySelectorAll('.wg-tab').forEach(b=>{const on=b.dataset.tab===tab;b.classList.toggle('on',on);b.setAttribute('aria-selected',String(on))});
 try{localStorage.setItem('wgTab',tab)}catch(e){}
 // maps and charts measured while hidden need a resize nudge
 [60,300].forEach(ms=>setTimeout(()=>window.dispatchEvent(new Event('resize')),ms));
 if(!opts||!opts.keepScroll)window.scrollTo({top:0});
}
function goTo(id){
 const node=$(id);if(!node)return;
 const t=tabOf(node);if(t&&t!==current)show(t,{keepScroll:true});
 setTimeout(()=>node.scrollIntoView({behavior:'smooth',block:'start'}),80);
}
document.querySelectorAll('.wg-tab').forEach(b=>b.onclick=()=>show(b.dataset.tab));
document.addEventListener('click',e=>{                       // in-page links (e.g. "Add website monitor") may point into another tab
 const a=e.target.closest&&e.target.closest('a[href^="#"]');
 if(a&&a.getAttribute('href').length>1){const t=$(a.getAttribute('href').slice(1));if(t){e.preventDefault();goTo(t.id)}}
 const g=e.target.closest&&e.target.closest('[data-go]');if(g)goTo(g.dataset.go);
});
let saved='overview';try{saved=localStorage.getItem('wgTab')||'overview'}catch(e){}
show(saved,{keepScroll:true});

/* ---------------- security score (explainable, never invented) ---------------- */
const SEV_PTS={critical:20,high:12,medium:6,low:2};
function computeScore(ov,atk){
 const targets=ov&&Array.isArray(ov.targets)?ov.targets:[];
 if(!targets.length)return {score:null,why:[],reason:'Add a website monitor to calculate a posture score.'};
 let score=100;const why=[];
 const take=(label,pts,cap,left)=>{const p=Math.min(pts,cap);if(p>0){score-=p;why.push({label,pts:p})}};
 const down=targets.filter(t=>t.state==='down');
 take(down.length+' site(s) down',down.length*25,40);
 const alerts=(ov.active_alerts||[]).filter(a=>a.key!=='down');
 take(alerts.length+' open monitor alert(s)',alerts.reduce((s,a)=>s+(SEV_PTS[String(a.severity).toLowerCase()]||2),0),40);
 const tls=targets.map(t=>t.tls_days).filter(d=>typeof d==='number');
 take(tls.filter(d=>d<30).length+' certificate(s) expiring within 30 days',tls.reduce((s,d)=>s+(d<7?15:d<21?8:d<30?4:0),0),20);
 if(atk&&atk.enabled){
  const high=(atk.events||[]).some(e=>e&&e.severity==='high'&&!e.replay&&atk.now-Number(e.ts||0)<=300);
  if(high)take('high-severity attacks in the last 5 minutes',10,10);
  else if((atk.last_hour||0)>0)take('attack activity in the last hour',3,3);
 }
 return {score:Math.max(0,Math.round(score)),why,reason:null};
}
const grade=s=>s>=85?['Good','good']:s>=65?['Fair','fair']:s>=40?['At risk','risk']:['Critical','crit'];
function render(ov,atk){
 const targets=ov&&Array.isArray(ov.targets)?ov.targets:null;
 const r=computeScore(ov,atk);
 const ring=$('wbRing');
 if(r.score==null){$('wbScore').textContent='—';ring.style.setProperty('--pct','0');ring.dataset.grade='none';$('wbGrade').textContent=ov?'No score yet':'Data unavailable';
  $('wbSub').textContent=ov?r.reason:'The monitor data could not be loaded. Check that the WebGuard server is running.'}
 else{const [g,k]=grade(r.score);$('wbScore').textContent=r.score;ring.style.setProperty('--pct',r.score);ring.dataset.grade=k;$('wbGrade').textContent=g;
  $('wbSub').textContent=r.why.length?'Points are deducted for the issues below.':'No deductions: everything monitored looks healthy.'}
 const why=$('wbWhy');why.replaceChildren();
 [['Start',100]].concat(r.why.map(w=>[w.label,-w.pts])).forEach(([l,p])=>why.append(el('li',null,l+': '+p)));
 why.append(el('li','muted','Only live monitor and attack-log data is used. Scan findings and threat-feed matches are shown elsewhere and are not scored.'));
 // KPI cards
 if(targets){const up=targets.filter(t=>t.state==='ok').length,down=targets.filter(t=>t.state==='down').length;
  $('wbSites').textContent=targets.length;$('wbSitesSub').textContent=targets.length?`${up} healthy · ${down} down`:'None yet';
  const alerts=ov.active_alerts||[];$('wbInc').textContent=alerts.length;$('wbIncSub').textContent=alerts.length?`${alerts.filter(a=>['high','critical'].includes(String(a.severity).toLowerCase())).length} high or critical`:'All clear';
  const d=targets.map(t=>t.tls_days).filter(x=>typeof x==='number');
  $('wbTls').textContent=d.length?Math.min(...d)+' d':'—';$('wbTlsSub').textContent=d.length?'soonest of '+d.length+' certificate(s)':'No certificate data yet';
  const f=$('wbFind');f.replaceChildren();
  alerts.slice(0,5).forEach(a=>{const li=el('li');li.append(el('span','wb-sev '+String(a.severity).toLowerCase(),String(a.severity).toUpperCase()),document.createTextNode(' '+(a.title||'Alert')),el('small','muted',' · '+String(a.url||'').replace(/^https?:\/\//,'')));f.append(li)});
  if(!alerts.length)f.append(el('li','muted',targets.length?'No open alerts.':'Add a website monitor to see findings here.'));
 }else{['wbSites','wbInc','wbTls'].forEach(i=>$(i).textContent='—');$('wbFind').replaceChildren(el('li','muted','Monitor data unavailable.'))}
 if(atk){$('wbAtk').textContent=atk.enabled?(atk.last_hour||0):'Off';$('wbAtkSub').textContent=atk.enabled?`${atk.last_5_min||0} in the last 5 min`:'Add an access log in Live Attacks'}
 else{$('wbAtk').textContent='—';$('wbAtkSub').textContent='Data unavailable'}
}
async function getJSON(u){try{const r=await fetch(u,{cache:'no-store'});return r.ok?await r.json():null}catch(e){return null}}
function setIntelCard(id,state,message){const n=$(id);if(!n)return;n.dataset.state=state;n.textContent=message;}
async function refreshIntelCards(){
 const [sentinel,trust,idsips]=await Promise.all([getJSON('/api/sentinel/intelligence'),getJSON('/api/digital-trust'),getJSON('/api/security/ids-ips')]);
 if(!sentinel){setIntelCard('wgSentinelCardStatus','unavailable','UNAVAILABLE · Sentinel evidence service could not be reached.');}
 else if(sentinel.available&&Number(sentinel.events_considered)>0){setIntelCard('wgSentinelCardStatus','available',`LIVE DATA · ${sentinel.events_considered} qualifying event(s) · ${sentinel.unique_public_sources||0} public source(s)`);}
 else{setIntelCard('wgSentinelCardStatus','empty','NO DATA · No qualifying public-source events in configured access logs.');}
 if(!trust){setIntelCard('wgDigitalTrustCardStatus','unavailable','UNAVAILABLE · Saved-scan evidence service could not be reached.');}
 else if(trust.available&&Number(trust.metrics?.sites_assessed)>0){setIntelCard('wgDigitalTrustCardStatus','available',`DATA AVAILABLE · ${trust.metrics.sites_assessed} saved site scan(s) · ${trust.metrics.third_party_domains||0} observed domain(s)`);}
 else{setIntelCard('wgDigitalTrustCardStatus','empty','NO DATA · No saved website scan evidence is available.');}
 if(!idsips){setIntelCard('wgIdsIpsCardStatus','unavailable','UNAVAILABLE · IDS/IPS status service could not be reached.');}
 else{const i=idsips.ids||{},p=idsips.ips||{};if(i.state==='ACTIVE'){setIntelCard('wgIdsIpsCardStatus','available',`IDS ACTIVE · ${i.event_count||0} observed event(s) · IPS ${p.state||'UNKNOWN'}`);}else{setIntelCard('wgIdsIpsCardStatus','empty',`IDS ${i.state||'NO DATA'} · No active readable log evidence · IPS ${p.state||'UNKNOWN'}`);}}
}
async function refresh(){if(document.hidden)return;const [ov,atk]=await Promise.all([getJSON('/api/monitor/overview'),getJSON('/api/attack-logs/live?since=0')]);render(ov,atk);
 window.WG_DATA={ov,atk,at:Date.now()};document.dispatchEvent(new CustomEvent('wg:data'))}
window.WG={show,goTo,investigate,computeScore,grade};   // used by wg_decision.js (needs-attention card, views, pivot)
refresh();refreshIntelCards();setInterval(refresh,30000);setInterval(refreshIntelCards,30000);document.addEventListener('visibilitychange',()=>{if(!document.hidden){refresh();refreshIntelCards()}});

/* ---------------- investigate from anywhere ---------------- */
const IPISH=/^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{3,}:[0-9a-f:]*)$/i,DOMISH=/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;
function looksLikeTarget(v){v=v.trim().replace(/^https?:\/\//i,'').split(/[/?#]/)[0];return v&&(IPISH.test(v)||DOMISH.test(v))?v:null}
function investigate(v){show('investigate');const i=$('invTarget');if(i){i.value=v;setTimeout(()=>{const b=$('invRun');if(b&&!b.disabled)b.click()},150)}}
$('wbInvForm').onsubmit=e=>{e.preventDefault();const v=looksLikeTarget($('wbInvInput').value);if(v)investigate(v);else $('wbInvInput').placeholder='Enter a domain, URL or public IP'};

/* ---------------- command bar (Ctrl K) ---------------- */
const ACTIONS=[...Object.entries(LABEL).map(([t,l])=>({label:'Go to '+l,hint:'tab',run:()=>show(t)})),
 {label:'Add website monitor',hint:'Sites',run:()=>goTo('monitorPanel')},{label:'Start website scan',hint:'Scanner',run:()=>goTo('scannerPanel')},
 {label:'Open live attack map',hint:'Live Attacks',run:()=>goTo('atkPanel')},{label:'Open IDS / IPS Security Centre',hint:'Detection & Prevention',run:()=>goTo('idsIpsPanel')},{label:'Open threat intelligence',hint:'Threat Intel',run:()=>goTo('threatIntelPanel')},
 {label:'Open incident queue',hint:'Incidents',run:()=>goTo('incidentQueuePanel')},{label:'Full-screen Investigation Engine',hint:'Investigate',run:()=>{show('investigate');setTimeout(()=>{const b=$('invFull');if(b)b.click()},150)}}];
const ov=el('div','wg-cmd-overlay');ov.hidden=true;ov.setAttribute('role','dialog');ov.setAttribute('aria-modal','true');ov.setAttribute('aria-label','Command bar');
const box=el('div','wg-cmd');const inp=el('input');inp.placeholder='Type a domain or IP to investigate, or search the dashboard…';inp.setAttribute('aria-label','Command');
const list=el('ul','wg-cmd-list');list.setAttribute('role','listbox');box.append(inp,list,el('div','wg-cmd-foot','↑ ↓ to move · Enter to run · Esc to close'));ov.append(box);document.body.append(ov);
let rows=[],sel=0;
function build(){const q=inp.value.trim().toLowerCase();rows=[];const t=looksLikeTarget(inp.value);
 if(t)rows.push({label:'Investigate '+t,hint:'10 modules',run:()=>investigate(t)});
 ACTIONS.filter(a=>!q||a.label.toLowerCase().includes(q)||a.hint.toLowerCase().includes(q)).forEach(a=>rows.push(a));
 sel=0;paint()}
function paint(){list.replaceChildren();rows.slice(0,10).forEach((r,i)=>{const li=el('li',i===sel?'on':'');li.setAttribute('role','option');li.append(el('span',null,r.label),el('small','muted',r.hint));li.onclick=()=>run(r);li.onmouseenter=()=>{sel=i;paint()};list.append(li)});
 if(!rows.length)list.append(el('li','muted','No matches'))}
function run(r){close();r.run()}
function open(){ov.hidden=false;inp.value='';build();setTimeout(()=>inp.focus(),0)}
function close(){ov.hidden=true}
inp.addEventListener('input',build);
inp.addEventListener('keydown',e=>{if(e.key==='ArrowDown'){e.preventDefault();sel=Math.min(sel+1,Math.min(rows.length,10)-1);paint()}
 else if(e.key==='ArrowUp'){e.preventDefault();sel=Math.max(sel-1,0);paint()}else if(e.key==='Enter'&&rows[sel]){e.preventDefault();run(rows[sel])}});
ov.addEventListener('mousedown',e=>{if(e.target===ov)close()});
document.addEventListener('keydown',e=>{
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();ov.hidden?open():close()}
 else if(e.key==='Escape'&&!ov.hidden)close();
});
$('wgCmdBtn').onclick=open;
window.__wg={computeScore,show,looksLikeTarget};   // exposed for tests
})();
