// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard Investigation Engine panel. Talks only to /api/investigation/*; never touches the live attack-map code.
   All server text is inserted with textContent / createElement (no innerHTML), so results cannot inject markup. */
(function(){
const $=id=>document.getElementById(id);
if(!$('invRun'))return;
const el=(tag,cls,text)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(text!=null)n.textContent=text;return n};
let current=null;
async function api(path,opt){const r=await fetch(path,opt);const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Request failed');return d}

async function loadModules(){
 try{const d=await api('/api/investigation/modules');const box=$('invMods');box.replaceChildren();
  d.modules.filter(m=>m.id!=='reports').forEach(m=>{
   const l=el('label');const c=el('input');c.type='checkbox';c.checked=true;c.value=m.id;c.title=m.description;
   l.append(c,document.createTextNode(m.priority+'. '+m.title));if(m.active)l.append(el('span','inv-tag active','contacts target'));box.append(l)});
 }catch(e){$('invStatus').textContent='Could not load modules: '+e.message}
}
function renderCase(c){
 current=c;const out=$('invOut');out.replaceChildren();
 const s=c.summary;const sum=el('div','inv-sum');
 sum.append(el('span','inv-chip',c.target.value+' ('+c.target.kind+')'),el('span','inv-chip',s.findings+' finding(s)'));
 ['critical','high','medium','low','info'].forEach(k=>{if(s.by_severity[k]){const chip=el('span','inv-chip');chip.append(el('span','inv-sev '+k,k.toUpperCase()),document.createTextNode(' '+s.by_severity[k]));sum.append(chip)}});
 sum.append(el('span','inv-chip',s.modules_run+' ran · '+s.modules_skipped+' skipped · '+s.modules_failed+' failed'));
 out.append(sum);
 const rep=el('p','inv-links');
 [['html','Open HTML report'],['md','Markdown'],['json','JSON']].forEach(([f,t])=>{const a=el('a',null,t);a.href='/api/investigation/cases/'+encodeURIComponent(c.case_id)+'/report?format='+f;a.target='_blank';a.rel='noopener';rep.append(a)});
 out.append(rep);
 c.results.forEach(r=>{
  const d=el('details','inv-mod');if(r.findings.length)d.open=true;
  const sm=el('summary');sm.append(document.createTextNode(r.priority+'. '+r.title+' '));
  const worst=r.findings[0];if(worst)sm.append(el('span','inv-sev '+worst.severity,worst.severity.toUpperCase()));
  sm.append(el('small',null,' '+r.status+' · '+r.summary));d.append(sm);
  const b=el('div','inv-body');
  if(r.findings.length){const ul=el('ul');r.findings.forEach(f=>{const li=el('li');li.append(el('span','inv-sev '+f.severity,f.severity.toUpperCase()),document.createTextNode(' '),el('strong',null,f.title),document.createTextNode('. '+f.detail));ul.append(li)});b.append(ul)}
  r.errors.forEach(e=>b.append(el('div','inv-note','Note: '+e)));
  if(r.sources&&r.sources.length)b.append(el('small',null,'Sources: '+r.sources.join('; ')));
  if(r.data&&Object.keys(r.data).length){const det=el('details');det.append(el('summary',null,'Raw evidence'),el('pre','inv-pre',JSON.stringify(r.data,null,2)));b.append(det)}
  d.append(b);out.append(d)});
}
async function loadCases(){
 try{const d=await api('/api/investigation/cases');const b=$('invCases');b.replaceChildren();
  if(!d.cases.length){const tr=el('tr');const td=el('td',null,'No investigations yet.');td.colSpan=5;tr.append(td);b.append(tr);return}
  d.cases.forEach(c=>{const tr=el('tr');
   [c.created_utc.replace('T',' ').replace('Z',''),c.target,c.kind,(c.highest_severity||'none')+' · '+c.findings].forEach(t=>tr.append(el('td',null,t)));
   const td=el('td');const open=el('button','secondary','Open');open.onclick=async()=>{try{renderCase(await api('/api/investigation/cases/'+encodeURIComponent(c.case_id)));$('invOut').scrollIntoView({behavior:'smooth'})}catch(e){$('invStatus').textContent=e.message}};
   const del=el('button','secondary','Delete');del.onclick=async()=>{if(!confirm('Delete this investigation?'))return;try{await api('/api/investigation/cases/'+encodeURIComponent(c.case_id),{method:'DELETE'});loadCases()}catch(e){$('invStatus').textContent=e.message}};
   td.append(open,document.createTextNode(' '),del);tr.append(td);b.append(tr)});
 }catch(e){$('invStatus').textContent=e.message}
}
$('invRun').onclick=async()=>{
 const st=$('invStatus'),btn=$('invRun'),target=$('invTarget').value.trim();
 if(!target){st.textContent='Enter a domain, URL or public IP address.';return}
 const modules=[...document.querySelectorAll('#invMods input:checked')].map(i=>i.value);
 if(!modules.length){st.textContent='Select at least one module.';return}
 btn.disabled=true;st.textContent='Investigating… this can take up to a minute.';
 try{const c=await api('/api/investigation/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target,modules,authorized:$('invAuth').checked})});
  renderCase(c);st.textContent='Completed · case '+c.case_id;loadCases()}
 catch(e){st.textContent=e.message}finally{btn.disabled=false}
};
$('invTarget').addEventListener('keydown',e=>{if(e.key==='Enter')$('invRun').click()});
// Full-screen mode: CSS overlay (works everywhere) plus the browser Fullscreen API when available. Esc exits.
const panel=$('investigationPanel'),fullBtn=$('invFull');
function setFull(on){
 panel.classList.toggle('inv-fullscreen',on);document.body.classList.toggle('inv-lock',on);
 fullBtn.textContent=on?'Exit full screen':'Full screen';fullBtn.setAttribute('aria-pressed',String(on));
 try{if(on&&panel.requestFullscreen)panel.requestFullscreen().catch(()=>{});else if(!on&&document.fullscreenElement)document.exitFullscreen().catch(()=>{})}catch(e){}
 if(on)panel.scrollTop=0;
}
fullBtn.onclick=()=>setFull(!panel.classList.contains('inv-fullscreen'));
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&panel.classList.contains('inv-fullscreen'))setFull(false)});
document.addEventListener('fullscreenchange',()=>{if(!document.fullscreenElement&&panel.classList.contains('inv-fullscreen'))setFull(false)});
loadModules();loadCases();
})();
