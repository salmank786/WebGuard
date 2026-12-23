// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* SSL/TLS certificate assessment panel (Sites tab). 3.25: moved out of index.html, where it sat inside the Plotly
   <script src> tag; browsers ignore code inside a script tag that has a src, so the button never worked. Each finding
   is now shown as its own card with how to fix it. All text is inserted with textContent. */
(() => {
document.getElementById('certRun').onclick=async()=>{
 const button=document.getElementById('certRun'),status=document.getElementById('certStatus');
 const url=document.getElementById('certUrl').value.trim();
 if(!url){status.textContent='Enter an HTTPS website address.';return}
 if(!document.getElementById('certAuthorized').checked){status.textContent='Please confirm authorisation before running the assessment.';return}
 button.disabled=true;status.textContent='Connecting and assessing the TLS certificate…';
 try{
  const response=await fetch('/api/certificate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url,authorized:true})});
  const data=await response.json();
  if(!response.ok)throw new Error(data.error||'Assessment failed');
  document.getElementById('certGrade').textContent=data.grade||'—';
  document.getElementById('certScore').textContent=(data.risk_score??'—')+'/100';
  document.getElementById('certDays').textContent=data.days_remaining??'—';
  document.getElementById('certTls').textContent=data.tls_version||'—';
  const rows=[
   ['Host',data.host+':'+data.port],['Subject',data.subject_cn],['Issuer',data.issuer],
   ['Valid from',data.not_before],['Valid until',data.not_after],['Currently valid',data.currently_valid?'Yes':'No'],['Hostname match',data.hostname_match?'Yes':'No'],
   ['Certificate chain trusted',data.chain_trusted?'Yes':'No'],['Chain verification',data.chain_error||'Trusted'],
   ['Subject Alternative Names',(data.sans||[]).join(', ')||'Not present'],['Public key',data.key_type+' · '+data.key_size+' bits'],
   ['Signature algorithm',data.signature_algorithm],['Cipher',data.cipher],['SHA-256 fingerprint',data.sha256_fingerprint],
   ['Embedded SCT detected',data.has_sct?'Yes':'No'],['OCSP/CRL endpoint detected',data.has_ocsp_or_crl?'Yes':'No']
  ];
  const body=document.getElementById('certDetails');body.replaceChildren();
  rows.forEach(([k,v])=>{
   const tr=document.createElement('tr'),th=document.createElement('th'),td=document.createElement('td');
   th.textContent=k;td.textContent=(v??'—').toString();tr.append(th,td);body.append(tr);
  });
  /* 3.25: one card per finding, worst first, each with how to fix it */
  const RANK={critical:0,high:1,medium:2,low:3,info:4},box=document.getElementById('certFindings');box.replaceChildren();
  const fs=(data.findings||[]).slice().sort((a,b)=>(RANK[a.severity]??9)-(RANK[b.severity]??9));
  const h=document.createElement('h3');h.textContent=fs.length?'Findings and how to fix them ('+fs.length+')':'No findings: nothing to fix.';box.append(h);
  fs.forEach(f=>{
   const card=document.createElement('div');card.className='cert-fix sev-'+f.severity;
   const top=document.createElement('p');top.className='cert-fix-top';
   const chip=document.createElement('span');chip.className='cert-sev';chip.textContent=f.severity;
   const t=document.createElement('strong');t.textContent=f.title;top.append(chip,t);
   const d=document.createElement('p');d.className='muted';d.textContent=f.detail;
   card.append(top,d);
   if(f.fix){const x=document.createElement('p');x.className='cert-fix-how';const b=document.createElement('b');b.textContent='How to fix: ';x.append(b,f.fix);card.append(x)}
   box.append(card);
  });
  if(fs.length){const n=document.createElement('p');n.className='muted';n.textContent='WebGuard only reads the certificate. Make these changes on your server, then run the assessment again to confirm.';box.append(n)}
  status.textContent='Assessment completed · passive TLS handshake · '+new Date().toLocaleTimeString();
 }catch(error){status.textContent=error.message}
 finally{button.disabled=false}
};
})();
