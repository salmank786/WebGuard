// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard: OSINT link map (assets of one investigated domain) and the audit log table.
   Data comes from /api/link-map* and /api/audit. All server text is inserted with textContent or SVG attributes set through
   setAttribute (never innerHTML), so lookup results cannot inject markup. Assets only: no people or profiles. */
(function(){
const $=id=>document.getElementById(id);
if(!$('lmSvg'))return;
const NS='http://www.w3.org/2000/svg';
const el=(tag,cls,text)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(text!=null)n.textContent=text;return n};
const sv=(tag,attrs,cls)=>{const n=document.createElementNS(NS,tag);if(cls)n.setAttribute('class',cls);for(const k in attrs||{})n.setAttribute(k,attrs[k]);return n};
async function api(path,opt){const r=await fetch(path,opt);const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Request failed');return d}
const W=1000,H=620;
let graph=null,sel=null,pos={},nodeEls={},edgeEls={};
const CONF_TEXT={confirmed:['Confirmed by a record','Read directly from a record, log or handshake.'],inferred:['Inferred','Derived by reasoning from two or more records; not directly observed.'],similar:['Similarity only','Name similarity only; no record connects them.']};
const TYPE_NAME={domain:'Domain',subdomain:'Host (subdomain)',mail:'Mail host',nameserver:'Nameserver',external:'External host',ip:'IP address',network:'Network (ASN)',registrar:'Registrar',policy:'Mail policy',certificate:'Certificate'};
const SHAPE={domain:'hex',network:'hex',ip:'rect',registrar:'rect',policy:'rect',certificate:'rect'};
const RING={domain:0,subdomain:210,mail:210,nameserver:210,external:210,registrar:210,policy:210,certificate:210,ip:330,network:440};

/* ------------------------------------------------------------------ layout (deterministic radial layout) */
/* Domain in the centre; hosts, mail policy, certificate and registrar on an inner ring; IPs outside, next to the hosts that use
   them; networks at the edge, next to their IPs. Angles are nudged apart so labels rarely collide; drag any asset to adjust. */
function nudge(list,gap){
 if(!list.length)return;const g=Math.min(gap,2*Math.PI/list.length);list.sort((x,y)=>x.a-y.a);
 for(let pass=0;pass<6;pass++){for(let i=1;i<list.length;i++)if(list[i].a-list[i-1].a<g)list[i].a=list[i-1].a+g;
  const over=list[list.length-1].a-list[0].a-(2*Math.PI-g);if(over>0){list.forEach((o,i)=>{o.a-=over*i/Math.max(1,list.length-1)})}}
}
function meanAngle(angs){let sx=0,sy=0;angs.forEach(a=>{sx+=Math.cos(a);sy+=Math.sin(a)});return Math.atan2(sy,sx)}
function layout(nodes,edges){
 const RX=440,RY=272,cx=W/2,cy=H/2,out={},ang={},rad={};
 const adj={};edges.forEach(e=>{(adj[e.source]=adj[e.source]||[]).push(e.target);(adj[e.target]=adj[e.target]||[]).push(e.source)});
 const type={};nodes.forEach(n=>{type[n.id]=n.type});
 const dom=nodes.find(n=>n.type==='domain');if(dom)out[dom.id]={x:cx,y:cy};
 const asnOf=id=>{for(const q of adj[id]||[]){if(type[q]==='ip'){const n=(adj[q]||[]).find(z=>type[z]==='network');if(n)return n}}return 'zz'};
 const A=nodes.filter(n=>['subdomain','mail','nameserver','external','registrar','policy','certificate'].includes(n.type))
  .sort((x,y)=>(asnOf(x.id)<asnOf(y.id)?-1:asnOf(x.id)>asnOf(y.id)?1:0)||x.type.localeCompare(y.type)||x.label.localeCompare(y.label));
 A.forEach((n,i)=>{ang[n.id]=-Math.PI/2+2*Math.PI*i/Math.max(1,A.length);rad[n.id]=A.length>14?(i%2?0.66:0.46):0.54});
 const I=nodes.filter(n=>n.type==='ip'),orphans=[];
 I.forEach(n=>{const near=(adj[n.id]||[]).filter(q=>ang[q]!=null);if(near.length)ang[n.id]=meanAngle(near.map(q=>ang[q]));else orphans.push(n)});
 orphans.forEach((n,i)=>{ang[n.id]=Math.PI/2+2*Math.PI*i/Math.max(1,orphans.length)+0.3});
 const ipList=I.map(n=>({id:n.id,a:ang[n.id]}));nudge(ipList,0.24);ipList.forEach(o=>{ang[o.id]=o.a;rad[o.id]=0.76});
 nodes.forEach(n=>{if(n.type==='domain'||n.type==='network')return;const a=ang[n.id]??0,r=rad[n.id]??0.8;out[n.id]={x:cx+RX*r*Math.cos(a),y:cy+RY*r*Math.sin(a)}});
 /* Networks: a fixed distance outward from the mean position of their IPs, so they never sit on top of an IP. */
 nodes.filter(n=>n.type==='network').forEach(n=>{
  const ips=(adj[n.id]||[]).filter(q=>out[q]);let mx=cx,my=cy+1;if(ips.length){mx=ips.reduce((t,q)=>t+out[q].x,0)/ips.length;my=ips.reduce((t,q)=>t+out[q].y,0)/ips.length}
  let dx=mx-cx,dy=my-cy;const d=Math.sqrt(dx*dx+dy*dy)||1;dx/=d;dy/=d;
  out[n.id]={x:Math.max(45,Math.min(W-45,mx+dx*78)),y:Math.max(45,Math.min(H-50,my+dy*72))};
 });
 return out;
}

/* ------------------------------------------------------------------ drawing */
function shapeFor(n){
 const c=n.type==='domain'?26:n.type==='network'?20:16,g=sv('g',{});
 let s;
 if(SHAPE[n.type]==='hex'){const pts=[0,1,2,3,4,5].map(i=>{const a=Math.PI/3*i+Math.PI/6;return (c*Math.cos(a)).toFixed(1)+','+(c*Math.sin(a)).toFixed(1)}).join(' ');s=sv('polygon',{points:pts})}
 else if(SHAPE[n.type]==='rect')s=sv('rect',{x:-c*1.1,y:-c*0.7,width:c*2.2,height:c*1.4,rx:6});
 else s=sv('circle',{r:c});
 s.setAttribute('class','lm-shape'+(n.type==='external'?' lm-dashed':''));g.append(s);return g;
}
function drawNode(n){
 const g=sv('g',{tabindex:'0',role:'button','aria-label':(TYPE_NAME[n.type]||n.type)+' '+n.label},'lm-node lm-t-'+n.type+(n.risk?' lm-risk':''));
 g.append(shapeFor(n));
 const txt=sv('text',{y:n.type==='domain'?44:30},'lm-label');txt.textContent=n.label.length>24?n.label.slice(0,23)+'…':n.label;g.append(txt);
 if(n.sub){const t2=sv('text',{y:n.type==='domain'?57:42},'lm-sub');t2.textContent=n.sub.length>30?n.sub.slice(0,29)+'…':n.sub;g.append(t2)}
 if(n.country_code&&WGFlag.valid(n.country_code)){
  g.append(sv('rect',{x:8,y:-30,width:22,height:16,rx:2},'lm-flagbox'));
  g.append(sv('image',{href:WGFlag.url(n.country_code),x:9,y:-29,width:20,height:14,preserveAspectRatio:'xMidYMid slice'}));
  const tt=sv('title');tt.textContent=(n.country_name||n.country_code)+' ('+n.country_code+') · '+n.country_source;g.append(tt);
 }
 g.addEventListener('click',()=>select({kind:'node',id:n.id}));
 g.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();select({kind:'node',id:n.id})}});
 drag(g,n.id);
 return g;
}
function drag(g,id){
 let on=false,moved=false;const svg=$('lmSvg');
 const pt=ev=>{const r=svg.getBoundingClientRect();return {x:(ev.clientX-r.left)*W/r.width,y:(ev.clientY-r.top)*H/r.height}};
 g.addEventListener('pointerdown',ev=>{on=true;moved=false;g.setPointerCapture(ev.pointerId)});
 g.addEventListener('pointermove',ev=>{if(!on)return;moved=true;const q=pt(ev);pos[id]={x:Math.max(20,Math.min(W-20,q.x)),y:Math.max(20,Math.min(H-20,q.y))};place(id)});
 g.addEventListener('pointerup',ev=>{on=false;g.releasePointerCapture(ev.pointerId)});
 g.addEventListener('click',ev=>{if(moved){ev.stopImmediatePropagation();moved=false}},true);
}
function place(id){
 const q=pos[id];if(nodeEls[id])nodeEls[id].setAttribute('transform',`translate(${q.x.toFixed(1)},${q.y.toFixed(1)})`);
 graph.edges.forEach(e=>{if(e.source!==id&&e.target!==id)return;const els=edgeEls[e.id];if(!els)return;const a=pos[e.source],b=pos[e.target];
  ['line','hit'].forEach(k=>{els[k].setAttribute('x1',a.x);els[k].setAttribute('y1',a.y);els[k].setAttribute('x2',b.x);els[k].setAttribute('y2',b.y)});
  if(els.label){els.label.setAttribute('x',(a.x+b.x)/2);els.label.setAttribute('y',(a.y+b.y)/2-4)}});
}
function render(){
 const svg=$('lmSvg');svg.replaceChildren();nodeEls={};edgeEls={};
 if(!graph||!graph.nodes.length){return}
 const showInf=$('lmInferred').checked,showLab=$('lmLabels').checked;
 const eg=sv('g',{}),ng=sv('g',{});svg.append(eg,ng);
 graph.edges.filter(e=>showInf||e.confidence!=='inferred').forEach(e=>{
  const a=pos[e.source],b=pos[e.target];if(!a||!b)return;
  const line=sv('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y},'lm-edge lm-conf-'+e.confidence);
  const hit=sv('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y},'lm-hit');
  hit.addEventListener('click',()=>select({kind:'edge',id:e.id}));
  const els={line,hit};eg.append(line,hit);
  if(showLab){const t=sv('text',{x:(a.x+b.x)/2,y:(a.y+b.y)/2-4},'lm-edge-label');t.textContent=e.label;eg.append(t);els.label=t}
  edgeEls[e.id]=els;
 });
 graph.nodes.forEach(n=>{const g=drawNode(n);nodeEls[n.id]=g;ng.append(g);const q=pos[n.id];g.setAttribute('transform',`translate(${q.x.toFixed(1)},${q.y.toFixed(1)})`)});
 paintSelection();
}
function paintSelection(){
 Object.values(nodeEls).forEach(g=>g.classList.remove('sel'));Object.values(edgeEls).forEach(e=>e.line.classList.remove('sel'));
 if(!sel)return;if(sel.kind==='node'&&nodeEls[sel.id])nodeEls[sel.id].classList.add('sel');if(sel.kind==='edge'&&edgeEls[sel.id])edgeEls[sel.id].line.classList.add('sel');
}

/* ------------------------------------------------------------------ side panel */
function evidenceList(items){
 const ul=el('ul','lm-ev');
 (items||[]).forEach(ev=>{const li=el('li');li.append(el('b',null,ev.source||ev.module||'source'));
  li.append(document.createTextNode(' · '+(ev.observed_utc||'time not recorded')+' · '));
  if(ev.case_id){const a=el('a',null,'case '+String(ev.case_id).slice(0,8));a.href='/api/investigation/cases/'+encodeURIComponent(ev.case_id)+'/report?format=html';a.target='_blank';a.rel='noopener';li.append(a)}else li.append(document.createTextNode('derived'));
  li.append(el('div','lm-ev-detail',ev.detail||''));ul.append(li)});
 if(!ul.children.length)ul.append(el('li',null,'No evidence recorded.'));return ul;
}
function chip(text,cls){return el('span','lm-chip'+(cls?' '+cls:''),text)}
function sideSummary(){
 const side=$('lmSide');side.replaceChildren();if(!graph)return;
 const s=graph.summary;side.append(el('h3',null,graph.target));
 const row=el('div','lm-chips');row.append(chip(s.nodes+' assets'),chip(s.edges+' links'));Object.entries(s.by_confidence).forEach(([k,v])=>row.append(chip(v+' '+(CONF_TEXT[k]||[k])[0].toLowerCase(),'lm-c-'+k)));side.append(row);
 if(s.risks)side.append(el('p','lm-warn',s.risks+' asset(s) flagged as needing attention (red outline). Flags are leads to confirm, not verdicts.'));
 if(s.hidden_hosts)side.append(el('p','muted',s.hidden_hosts+' more host name(s) are not drawn (the map shows the 40 most relevant).'));
 if(s.ips_without_network)side.append(el('p','muted',s.ips_without_network+' IP address(es) have no network record yet. Use "Look up networks for this map".'));
 if(s.countries.length){side.append(el('h4',null,'Countries (registry or approximate location)'));const cr=el('div','lm-countries');
  s.countries.forEach(c=>{const f=el('span','lm-country');const img=WGFlag.el(c.code,c.name);if(img)f.append(img);f.append(document.createTextNode(' '+(c.name||c.code)+' · '+c.nodes));cr.append(f)});side.append(cr)}
 const used=el('p','muted','Built from '+graph.cases_used.length+' saved case(s): '+graph.cases_used.map(c=>String(c.created_utc||'').slice(0,16).replace('T',' ')+' ('+c.modules.join(', ')+')').join('; ')+'.');side.append(used);
 side.append(el('p','muted lm-note',graph.note));side.append(el('p','muted','Select an asset or a link to see its evidence.'));
}
function select(s){
 sel=s;paintSelection();const side=$('lmSide');side.replaceChildren();if(!graph)return;
 const back=el('button','secondary iq-btn','Back to summary');back.type='button';back.onclick=()=>{sel=null;paintSelection();sideSummary()};
 if(s.kind==='node'){
  const n=graph.nodes.find(x=>x.id===s.id);if(!n)return sideSummary();
  side.append(back,el('h3',null,n.label),el('p','muted',(TYPE_NAME[n.type]||n.type)+(n.sub?' · '+n.sub:'')));
  if(n.country_code){const p=el('p','lm-country');const img=WGFlag.el(n.country_code,n.country_name);if(img)p.append(img);p.append(document.createTextNode(' '+(n.country_name||n.country_code)+' ('+n.country_code+') · '+n.country_source+(n.country_source==='approximate location'?'. IP location is approximate and identifies infrastructure, not people.':'. The registry country of the IP block is not necessarily where the server is.')));side.append(p)}
  if(n.type==='ip'&&!graph.edges.some(e=>e.source===n.id&&e.relation==='origin ASN'))side.append(el('p','muted','No network record yet for this IP. Use "Look up networks for this map".'));
  if(n.risk){const r=el('div','lm-chips');r.append(chip('needs attention: '+n.risk,'lm-c-risk'));n.flags.forEach(f=>r.append(chip(f.replace(/_/g,' '))));side.append(r)}
  side.append(el('h4',null,'Links'));const ul=el('ul','lm-links');
  graph.edges.filter(e=>e.source===n.id||e.target===n.id).forEach(e=>{const other=graph.nodes.find(x=>x.id===(e.source===n.id?e.target:e.source));const li=el('li');const b=el('button','lm-linkbtn',e.label+' → '+(other?other.label:'?'));b.type='button';b.onclick=()=>select({kind:'edge',id:e.id});li.append(b,document.createTextNode(' '),chip((CONF_TEXT[e.confidence]||[e.confidence])[0],'lm-c-'+e.confidence));ul.append(li)});
  side.append(ul);
  if(n.evidence.length){side.append(el('h4',null,'Evidence for this asset'));side.append(evidenceList(n.evidence))}
 }else{
  const e=graph.edges.find(x=>x.id===s.id);if(!e)return sideSummary();
  const a=graph.nodes.find(x=>x.id===e.source),b=graph.nodes.find(x=>x.id===e.target);
  side.append(back,el('h3',null,(a?a.label:'?')+' → '+(b?b.label:'?')),el('p','muted',e.label));
  const c=CONF_TEXT[e.confidence]||[e.confidence,''];const r=el('div','lm-chips');r.append(chip(c[0],'lm-c-'+e.confidence));side.append(r,el('p','muted',c[1]));
  side.append(el('h4',null,'Evidence'),evidenceList(e.evidence),el('p','muted','A link is a lead, not proof of ownership or control.'));
 }
}

/* ------------------------------------------------------------------ loading */
async function loadTargets(keep){
 const d=await api('/api/link-map/targets');const s=$('lmTarget');const cur=keep||s.value;s.replaceChildren();
 d.targets.forEach(t=>{const o=el('option',null,t.target+' ('+t.cases+' case'+(t.cases===1?'':'s')+')');o.value=t.target;s.append(o)});
 if(cur&&d.targets.some(t=>t.target===cur))s.value=cur;return d.targets.length;
}
async function loadGraph(){
 const t=$('lmTarget').value;const st=$('lmStatus');
 if(!t){graph=null;render();$('lmSide').replaceChildren(el('p','muted','No saved domain investigation yet. Run one above (DNS, subdomains, IP/ASN and email modules give the richest map).'));st.textContent='Run an investigation of a domain above, then choose it here.';return}
 st.textContent='Building the map…';
 try{graph=await api('/api/link-map?target='+encodeURIComponent(t));setGraph(graph)}catch(e){st.textContent='Map unavailable: '+e.message}
}
function setGraph(g){graph=g;sel=null;pos=layout(g.nodes,g.edges);render();sideSummary();$('lmStatus').textContent=g.summary.nodes+' assets · '+g.summary.edges+' links · built from saved investigations; nothing is fetched when the map is drawn.'}
$('lmLoad').onclick=async()=>{try{await loadTargets();await loadGraph()}catch(e){$('lmStatus').textContent='Could not load: '+e.message}};
$('lmTarget').onchange=loadGraph;$('lmLabels').onchange=render;$('lmInferred').onchange=render;
$('lmNetworks').onclick=async()=>{
 if(!graph){$('lmStatus').textContent='Choose a domain first.';return}
 const n=graph.summary.ips_without_network;if(!n){$('lmStatus').textContent='Every IP in this map already has a network record.';return}
 if(!confirm('This sends '+Math.min(n,12)+' IP address(es) of this domain\u2019s own infrastructure to public lookup services (Cloudflare DNS-over-HTTPS, Team Cymru, rdap.org and the location provider) to find their network owner and country. The IPs themselves are not contacted. Continue?'))return;
 const b=$('lmNetworks');b.disabled=true;$('lmStatus').textContent='Looking up networks…';
 try{const g=await api('/api/link-map/networks',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:graph.target})});const looked=g.looked_up;setGraph(g);$('lmStatus').textContent+=' Looked up '+looked+' IP(s) just now'+(g.summary.ips_without_network?'; '+g.summary.ips_without_network+' still without a network record (failed, or more than 12).':'.')}
 catch(e){$('lmStatus').textContent='Lookup failed: '+e.message}finally{b.disabled=false;loadAudit()}
};

/* ------------------------------------------------------------------ export */
function download(name,blob){const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),2000)}
$('lmExportJson').onclick=()=>{if(!graph)return;download('webguard_link_map_'+graph.target+'.json',new Blob([JSON.stringify(Object.assign({exported_utc:new Date().toISOString()},graph),null,2)],{type:'application/json'}))};
$('lmExportSvg').onclick=async()=>{
 if(!graph)return;const src=$('lmSvg'),clone=src.cloneNode(true);clone.setAttribute('xmlns',NS);clone.setAttribute('xmlns:xlink','http://www.w3.org/1999/xlink');
 const orig=[...src.querySelectorAll('*')],copy=[...clone.querySelectorAll('*')];
 orig.forEach((o,i)=>{const cs=getComputedStyle(o),c=copy[i];['fill','stroke','stroke-width','stroke-dasharray','stroke-linecap','font-size','font-family','font-weight','text-anchor','opacity'].forEach(p=>{const v=cs.getPropertyValue(p);if(v)c.style.setProperty(p,v)})});
 const urls=[...new Set(copy.filter(c=>c.tagName==='image').map(c=>c.getAttribute('href')))],data={};
 await Promise.all(urls.map(async u=>{try{const t=await (await fetch(u)).text();data[u]='data:image/svg+xml;base64,'+btoa(unescape(encodeURIComponent(t)))}catch(_){}}));
 copy.filter(c=>c.tagName==='image').forEach(c=>{const u=c.getAttribute('href');if(data[u])c.setAttribute('href',data[u])});
 const bg=document.createElementNS(NS,'rect');bg.setAttribute('width',W);bg.setAttribute('height',H);bg.setAttribute('fill',getComputedStyle(document.body).backgroundColor||'#0b1220');clone.insertBefore(bg,clone.firstChild);
 const ttl=document.createElementNS(NS,'title');ttl.textContent='WebGuard link map: '+graph.target;clone.insertBefore(ttl,clone.firstChild);
 download('webguard_link_map_'+graph.target+'.svg',new Blob([new XMLSerializer().serializeToString(clone)],{type:'image/svg+xml'}));
};

/* ------------------------------------------------------------------ audit log */
async function loadAudit(){
 const st=$('auditStatus'),out=$('auditOut');st.textContent='Loading…';
 try{const d=await api('/api/audit?limit=60');out.replaceChildren();
  const tbl=el('table'),th=el('thead'),hr=el('tr');['Time (UTC)','Actor','Action','Target','Detail'].forEach(h=>hr.append(el('th',null,h)));th.append(hr);tbl.append(th);
  const tb=el('tbody');d.entries.forEach(e=>{const tr=el('tr');[e.ts_utc,e.actor,e.action_label,e.target,e.detail].forEach(v=>tr.append(el('td',null,v)));tb.append(tr)});
  if(!d.entries.length){const tr=el('tr'),td=el('td','muted','No actions recorded yet.');td.colSpan=5;tr.append(td);tb.append(tr)}
  tbl.append(tb);const wrap=el('div','tablewrap');wrap.append(tbl);out.append(wrap);st.textContent='Newest '+d.entries.length+' entries · this computer login: '+d.actor}
 catch(e){st.textContent='Audit log unavailable: '+e.message}
}
$('auditLoad').onclick=loadAudit;
document.querySelectorAll('.wg-tab[data-tab="investigate"]').forEach(b=>b.addEventListener('click',()=>{loadTargets().then(()=>{if(!graph)loadGraph()}).catch(()=>{});loadAudit()}));
loadTargets().then(loadGraph).catch(()=>{});loadAudit();
})();
