// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard 3.11 - Live attack map "Command layer".
   Adds to the existing map: a per-minute attack pulse chart with an explainable pressure level, a country leaderboard
   (click = fly to it), a time window (5 min / 1 h / all), Pause/Live, a possible-lead list and a full-screen war-room mode.
   Read-only: only GET /api/attack-map/pulse. Real data or an honest empty state; nothing is simulated.
   All text goes in with textContent (never innerHTML) so log-derived values cannot inject markup. */
(function(){
const $=id=>document.getElementById(id);
const el=(t,c,x)=>{const n=document.createElement(t);if(c)n.className=c;if(x!=null)n.textContent=x;return n};
const NS='http://www.w3.org/2000/svg';
const sv=(t,a)=>{const n=document.createElementNS(NS,t);for(const k in a)n.setAttribute(k,a[k]);return n};
const hm=ts=>new Date(ts*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'});
const PRESS={quiet:'Quiet',steady:'Steady',elevated:'Elevated',surge:'Surge'};
const mapEl=$('atkMap'),tools=document.querySelector('#atkPanel .wg32-map-tools'),G=window.WGAtkMap;
if(!mapEl||!tools||!G)return;

/* ---- layout: wrap map + command layer so the whole thing can go full screen ---- */
const stage=el('div','mp-stage');
mapEl.parentNode.insertBefore(stage,mapEl);
const mapHost=el('div','mp-maphost');
stage.append(mapHost);mapHost.append(mapEl);
const deck=el('div','mp-deck');stage.append(deck);

/* ---- controls added to the existing toolbar ---- */
const win=el('select');win.id='mpWindow';win.title='Show only events from this time window on the map';
[['0','All recorded'],['3600','Last hour'],['300','Last 5 minutes']].forEach(([v,t])=>{const o=el('option',null,t);o.value=v;win.append(o)});
const winLab=el('label',null,'Window ');winLab.append(win);
const pause=el('button','secondary','Pause map');pause.type='button';pause.id='mpPause';
const full=el('button','secondary','War-room mode');full.type='button';full.id='mpFull';
tools.append(winLab,pause,full);
win.onchange=()=>{G.maxAge=+win.value;G.refresh()};
pause.onclick=()=>{G.paused=!G.paused;pause.textContent=G.paused?'Resume live map':'Pause map';pause.classList.toggle('mp-on',G.paused);
 badge.hidden=!G.paused;if(!G.paused)G.refresh()};
const badge=el('span','mp-paused','Paused: new events are still counted and listed, but not animated');badge.hidden=true;tools.append(badge);
full.onclick=async()=>{
 try{if(document.fullscreenElement)await document.exitFullscreen();else await stage.requestFullscreen()}
 catch(e){stage.classList.toggle('mp-fake-full');onFs()}};
function onFs(){const on=document.fullscreenElement===stage||stage.classList.contains('mp-fake-full');
 full.textContent=on?'Exit war-room mode':'War-room mode';
 setTimeout(()=>{const m=G.map();if(m)m.invalidateSize()},150)}
document.addEventListener('fullscreenchange',onFs);
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&stage.classList.contains('mp-fake-full')){stage.classList.remove('mp-fake-full');onFs()}});

/* ---- command deck ---- */
const pCard=el('div','mp-card mp-pulse'),pHead=el('div','mp-head'),pTitle=el('b',null,'Attack pulse · last 60 minutes'),pLevel=el('span','mp-level mp-l-quiet','Waiting');
pHead.append(pTitle,pLevel);const pWhy=el('div','mp-why muted','Waiting for live data.'),pChart=el('div','mp-chart');
pCard.append(pHead,pChart,pWhy);
const cCard=el('div','mp-card'),cHead=el('div','mp-head'),cList=el('div','mp-countries');
cHead.append(el('b',null,'Where it comes from'),el('small','muted','click a country to fly there'));cCard.append(cHead,cList);
const lCard=el('div','mp-card'),lHead=el('div','mp-head'),lList=el('div','mp-leads');
lHead.append(el('b',null,'Worth a closer look'),el('small','muted','2xx/3xx answer to an attack-like request'));lCard.append(lHead,lList);
deck.append(pCard,cCard,lCard);

function drawChart(d){
 pChart.replaceChildren();
 if(!d.total){pChart.append(el('div','mp-empty','No attack-like requests recorded in this window.'));return}
 const W=600,H=90,n=d.buckets.length,bw=W/n,max=Math.max(1,d.peak);
 const svg=sv('svg',{viewBox:'0 0 '+W+' '+(H+14),preserveAspectRatio:'none',role:'img','aria-label':'Attack-like requests per minute, last '+d.minutes+' minutes'});
 svg.append(sv('line',{x1:0,x2:W,y1:H,y2:H,class:'mp-axis'}));
 d.buckets.forEach((b,i)=>{
  if(!b.total)return;
  const h=Math.max(2,b.total/max*(H-6)),hh=b.high/max*(H-6),x=i*bw+Math.min(1,bw*.15);
  const r=sv('rect',{x:x,y:H-h,width:Math.max(1,bw-2*Math.min(1,bw*.15)),height:h,class:'mp-bar'});
  const t=sv('title',{});t.textContent=hm(b.t)+' · '+b.total+' request'+(b.total===1?'':'s')+(b.high?' ('+b.high+' high severity)':'');r.append(t);svg.append(r);
  if(b.high)svg.append(sv('rect',{x:x,y:H-hh,width:Math.max(1,bw-2*Math.min(1,bw*.15)),height:hh,class:'mp-bar mp-high'}));
 });
 const first=sv('text',{x:2,y:H+11,class:'mp-tick'});first.textContent=hm(d.buckets[0].t);
 const last=sv('text',{x:W-2,y:H+11,class:'mp-tick','text-anchor':'end'});last.textContent=hm(d.buckets[n-1].t)+' · peak '+d.peak+'/min';
 svg.append(first,last);pChart.append(svg);
}
function drawCountries(d){
 cList.replaceChildren();
 if(!d.countries.length){cList.append(el('div','mp-empty','No located sources yet. Locations are looked up in the background for public IPs only.'));return}
 const max=d.countries[0].count;
 d.countries.forEach(c=>{
  const row=el('button','mp-crow');row.type='button';row.title='Fly to '+c.country;
  const fl=window.WGFlag&&WGFlag.el(c.code,c.country);if(fl)row.append(fl);
  const nm=el('span','mp-cname',c.country),bar=el('span','mp-cbar'),fill=el('i');fill.style.width=Math.max(4,c.count/max*100)+'%';bar.append(fill);
  row.append(nm,bar,el('b',null,c.count),el('small','muted',c.ips+' IP'+(c.ips===1?'':'s')+(c.high?' · '+c.high+' high':'')));
  row.onclick=()=>{const m=G.map();if(m&&isFinite(+c.lat)&&isFinite(+c.lon)){const t=G.target&&G.target();
   if(t)m.flyToBounds(L.latLngBounds([[+c.lat,+c.lon],t]).pad(.35),{duration:1.2,maxZoom:5});else m.flyTo([+c.lat,+c.lon],4,{duration:1.2})}};
  cList.append(row)});
}
function drawLeads(d){
 lList.replaceChildren();
 if(!d.leads.length){lList.append(el('div','mp-empty','None. No injection or file-probe request received a 2xx/3xx answer in this window.'));return}
 d.leads.forEach(l=>{const r=el('div','mp-lead');
  r.append(el('b',null,l.path||'/'),el('span','muted',(l.site||'site')+' · HTTP '+l.status+' · '+l.count+' request'+(l.count===1?'':'s')+' from '+l.ips+' IP'+(l.ips===1?'':'s')+' · last '+hm(l.last_ts)));
  lList.append(r)});
 lList.append(el('small','muted','A normal answer does not prove the attack worked. Check the page, its logs and your scan results.'));
}
async function load(){
 try{
  const r=await fetch('/api/attack-map/pulse?minutes=60',{cache:'no-store'});if(!r.ok)throw new Error('HTTP '+r.status);const d=await r.json();
  pLevel.textContent=d.enabled?(PRESS[d.pressure]||d.pressure):'Watcher stopped';pLevel.className='mp-level mp-l-'+(d.enabled?d.pressure:'quiet');
  pWhy.textContent=d.enabled?d.pressure_reason:'Start watching an access log above to fill the pulse.';
  drawChart(d);drawCountries(d);drawLeads(d);
 }catch(e){pWhy.textContent='Pulse unavailable: '+e.message}
}
load();setInterval(()=>{if(!document.hidden)load()},5000);
})();
