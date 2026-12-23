// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* Site detail overlay: everything WebGuard already knows about one site, assembled read-only.
   Opened by window.openSiteDetail(url) from the Sites table's "View" button. No new scans or
   checks are started here; it only reads /api/site/<site>, which itself only reads existing data. */
(function(){
  var ov=document.getElementById('siteDetailOverlay'); if(!ov) return;
  var body=document.getElementById('sdBody'), title=document.getElementById('sdTitle'), status=document.getElementById('sdStatus');
  var esc=function(v){return String(v==null?'':v).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})};
  var GC={A:['#1c7a54','#3ee08f'],B:['#8a7d12','#e9d629'],C:['#9a6a14','#ffc233'],D:['#a5481f','#ff7a45'],F:['#a3203a','#ff4d5e']};

  function hex(letterGrade){
    var c=GC[letterGrade]||['#17419f','#6f9be0'];
    return '<svg viewBox="0 0 60 66" width="56" role="img" aria-label="Grade '+esc(letterGrade||'none')+'">'
      +'<polygon points="30,3 56,18 56,48 30,63 4,48 4,18" fill="'+c[0]+'" stroke="'+c[1]+'" stroke-width="2"/>'
      +'<text x="30" y="43" text-anchor="middle" font-size="28" font-weight="700" fill="#fff">'+esc(letterGrade||'-')+'</text></svg>';
  }

  function miniChart(points){
    if(!points || points.length<2) return '<p class="muted">Not enough stored history yet for a trend line.</p>';
    var W=640,H=150,L=30,R=10,T=10,B=10;
    var lo=100; points.forEach(function(p){lo=Math.min(lo,p.score)}); lo=Math.max(0,Math.min(60,Math.floor((lo-5)/10)*10));
    var tmin=points[0].t, tmax=points[points.length-1].t; if(tmax-tmin<3600) tmax=tmin+3600;
    var x=function(t){return L+(t-tmin)/(tmax-tmin)*(W-L-R)}, y=function(v){return T+(100-v)/(100-lo)*(H-T-B)};
    var bands=[[90,100,'#3ee08f'],[80,90,'#e9d629'],[70,80,'#ffc233'],[60,70,'#ff7a45'],[0,60,'#ff4d5e']];
    var svg='<svg viewBox="0 0 '+W+' '+H+'" width="100%" style="display:block" role="img" aria-label="Grade history">';
    bands.forEach(function(b){var top=Math.min(100,b[1]),bot=Math.max(lo,b[0]); if(bot>=top)return;
      svg+='<rect x="'+L+'" y="'+y(top)+'" width="'+(W-L-R)+'" height="'+(y(bot)-y(top))+'" fill="'+b[2]+'" fill-opacity="0.07"/>';});
    svg+='<polyline points="'+points.map(function(p){return x(p.t).toFixed(1)+','+y(p.score).toFixed(1)}).join(' ')+'" fill="none" stroke="#5cc8ff" stroke-width="2.5" stroke-linejoin="round"/>';
    var last=points[points.length-1];
    svg+='<circle cx="'+x(last.t).toFixed(1)+'" cy="'+y(last.score).toFixed(1)+'" r="4" fill="#5cc8ff"/>';
    svg+='</svg>';
    return svg;
  }

  function letterOf(score){return score>=90?'A':score>=80?'B':score>=70?'C':score>=60?'D':'F'}

  function fixFirst(g){
    var fixes=(g && g.fix_first)||[];
    if(!fixes.length) return '<p class="muted">No ranked fixes right now. '+(g?'':'Add a monitor or run a scan to get a grade.')+'</p>';
    // Each fix's own grade_from/grade_to (from the server) is computed against the CURRENT score in isolation,
    // so when several fixes are shown together they can all say e.g. "F -> F" even though doing them one after
    // another does move the grade. Here we show that running total instead: apply the fixes in the order given.
    var running=g.score;
    return fixes.map(function(f,i){
      var before=running, after=Math.min(100, running+f.gain); running=after;
      var moved=letterOf(before)!==letterOf(after);
      return '<div class="sd-fix-row"><div class="sd-fix-n">'+(i+1)+'</div><div style="flex:1"><b>'+esc(f.action)+'</b>'
        +'<div class="muted" style="font-size:12px">'+esc(f.detail||'')+'</div></div>'
        +'<span class="iq-chip '+(moved?'good':'')+'">'+esc(letterOf(before))+' '+before+' &rarr; '+esc(letterOf(after))+' '+after+'</span></div>';
    }).join('')+'<p class="muted" style="font-size:11.5px;margin:8px 0 0">Shown as doing these in order, top to bottom. Each line alone may not move the letter grade; together they do.</p>';
  }

  function incidentRows(items){
    if(!items.length) return '<p class="muted">No open or recent items for this site.</p>';
    return items.map(function(i){
      return '<div class="iq-row"><span class="iq-sev iq-'+esc(i.severity)+'">'+esc(i.severity)+'</span>'
        +'<div><div class="iq-title">'+esc(i.title)+'<span class="iq-chip">'+esc(i.status)+'</span></div>'
        +'<div class="iq-meta">'+esc(i.source)+(i.since?' &middot; since '+esc(i.since):'')+'</div>'
        +'<div class="iq-meta">'+esc(i.detail)+'</div></div><div class="iq-score">'+esc(i.score)+'</div></div>';
    }).join('');
  }

  function copySnippet(text, el){
    var done=function(){var old=el.textContent;el.textContent='Copied!';setTimeout(function(){el.textContent=old},1200)};
    try{navigator.clipboard.writeText(text).then(done).catch(function(){})}catch(e){}
  }

  function attackerRows(list){
    if(!list.length) return '<p class="muted">No attack-log events recorded against this site yet.</p>';
    return list.map(function(a){
      var snips=a.block_snippets||{};
      var chips=Object.keys(snips).map(function(k){return '<span class="sd-snip" data-copy="'+esc(snips[k])+'" title="Click to copy">'+esc(k)+'</span>'}).join(' ');
      return '<div class="sd-atk-row"><span class="iq-chip '+(a.severity==='high'||a.severity==='critical'?'bad':'warn')+'">'+esc(a.severity)+'</span>'
        +'<b>'+esc(a.ip)+'</b><span class="muted" style="font-size:12px">'+esc(a.count)+' request(s) &middot; '+esc((a.types||[]).join(', ')||'unclassified')
        +(a.last_seen_utc?' &middot; last '+esc(a.last_seen_utc):'')+'</span><span style="margin-left:auto;display:flex;gap:6px;flex-wrap:wrap">'+chips+'</span></div>';
    }).join('');
  }

  function render(d){
    var g=d.grade, t=d.target;
    var letterGrade=g?g.grade:null;
    var stateLabel=t?({ok:'Up',down:'Down',alert:'Alert',pending:'Pending first check'}[t.state]||t.state):'Not monitored';
    var stateClass=t&&t.state==='down'?'r':t&&t.state==='alert'?'w':t&&t.state==='ok'?'g':'b';
    title.textContent=d.site;
    status.textContent='';
    body.innerHTML=
      '<div class="sd-top">'+hex(letterGrade)+'<div><div style="font-size:20px;font-weight:800">'+esc(d.site)
        +' <span class="pill iq-chip '+stateClass+'" style="margin-left:6px">'+esc(stateLabel)+'</span></div>'
        +'<div class="muted">'+(g?esc(g.summary):'No scan or monitor data yet')
        +(letterGrade?' &middot; '+esc(g.score)+' / 100':'')+(t&&t.last_check_utc?' &middot; checked '+esc(t.last_check_utc):'')+'</div></div></div>'
      +'<div class="sd-grid4">'
        +'<div class="stat"><strong>'+(t&&t.tls_days!=null?t.tls_days+' d':(t?'—':'n/a'))+'</strong><small>Certificate</small></div>'
        +'<div class="stat"><strong>'+(t&&t.dns&&t.dns.length?t.dns.length+' IPs':'—')+'</strong><small>DNS</small></div>'
        +'<div class="stat"><strong>'+(t&&t.tracked_header_count!=null?(t.tracked_header_count-(t.missing_headers||[]).length)+' of '+t.tracked_header_count:'—')+'</strong><small>Security headers</small></div>'
        +'<div class="stat"><strong>'+(t&&t.uptime_24h!=null?t.uptime_24h+'%':'—')+'</strong><small>Uptime 24h</small></div>'
      +'</div>'
      +'<div class="sd-two"><div class="iq-card"><div class="iq-cap">Grade history &middot; 30 days</div>'+miniChart((g&&g.history)||d.history||[])+'</div>'
        +'<div class="iq-card"><div class="iq-cap">Fix first</div>'+fixFirst(g)+'</div></div>'
      +'<div class="iq-card"><div class="iq-cap">Incidents for this site</div><div class="iq-list">'+incidentRows(d.incidents||[])+'</div></div>'
      +'<div class="iq-card"><div class="iq-cap">Attackers seen in the live log &middot; block on your own firewall</div>'
        +'<p class="muted" style="font-size:12px;margin-top:0">WebGuard never blocks an IP itself. These are copy-paste examples for your own server, firewall or Cloudflare.</p>'
        +attackerRows(d.attackers||[])+'</div>';
    body.querySelectorAll('.sd-snip').forEach(function(el){el.addEventListener('click',function(){copySnippet(el.dataset.copy,el)})});
  }

  window.openSiteDetail=function(url){
    var site=(function(u){try{return new URL(u.indexOf('//')>=0?u:'//'+u, 'http://x').hostname||u}catch(e){return u}})(url);
    ov.classList.remove('hidden'); title.textContent=site; status.textContent='Loading...'; body.innerHTML='';
    fetch('/api/site/'+encodeURIComponent(site),{cache:'no-store'}).then(function(r){return r.json().then(function(d){if(!r.ok)throw Error(d.error||'Request failed');return d})})
      .then(render).catch(function(e){status.textContent='Could not load this site: '+e.message});
  };
  document.getElementById('sdClose').addEventListener('click',function(){ov.classList.add('hidden')});
  ov.addEventListener('click',function(e){if(e.target===ov)ov.classList.add('hidden')});
  document.addEventListener('keydown',function(e){if(e.key==='Escape'&&!ov.classList.contains('hidden'))ov.classList.add('hidden')});
})();
