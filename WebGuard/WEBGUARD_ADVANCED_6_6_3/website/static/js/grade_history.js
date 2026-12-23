// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* Grade history: line chart of each site's stored A-F score over time. Read-only; plain SVG, no libraries. */
(function(){
  var host=document.getElementById('gradeHistory'); if(!host) return;
  var COLORS=['#2ee6a6','#5cc8ff','#ffb454','#ff4d8d','#a78bfa','#f0e442'];
  var W=1000,H=210,L=58,R=14,T=12,B=26;
  function el(n,a,t){var e=document.createElementNS('http://www.w3.org/2000/svg',n);for(var k in a)e.setAttribute(k,a[k]);if(t)e.textContent=t;return e}
  function fmt(t){var d=new Date(t*1000);return d.toLocaleDateString(undefined,{month:'short',day:'numeric'})}
  function draw(d){
    var body=host.querySelector('.gh-body'); body.textContent='';
    var sites=(d.sites||[]).filter(function(s){return s.points.length});
    var total=sites.reduce(function(n,s){return n+s.points.length},0);
    if(!total){body.appendChild(Object.assign(document.createElement('p'),{className:'muted',textContent:'No history yet. WebGuard stores one grade point per site per hour while it is open; the chart appears after the first points are recorded.'}));return}
    var tmin=Infinity,tmax=-Infinity;
    sites.forEach(function(s){s.points.forEach(function(p){tmin=Math.min(tmin,p.t);tmax=Math.max(tmax,p.t)})});
    if(tmax-tmin<3600)tmax=tmin+3600;
    var lo=100;sites.forEach(function(s){s.points.forEach(function(p){lo=Math.min(lo,p.score)})});lo=Math.max(0,Math.min(60,Math.floor((lo-5)/10)*10));
    var x=function(t){return L+(t-tmin)/(tmax-tmin)*(W-L-R)}, y=function(v){return T+(100-v)/(100-lo)*(H-T-B)};
    var svg=el('svg',{viewBox:'0 0 '+W+' '+H,width:'100%',role:'img','aria-label':'Grade history chart',class:'gh-svg'});
    var BANDS=[[90,100,'A','#3ee08f'],[80,90,'B','#e9d629'],[70,80,'C','#ffc233'],[60,70,'D','#ff7a45'],[0,60,'F','#ff4d5e']];
    BANDS.forEach(function(b){
      var top=Math.min(100,b[1]),bot=Math.max(lo,b[0]); if(bot>=top)return;
      svg.appendChild(el('rect',{x:L,y:y(top),width:W-L-R,height:y(bot)-y(top),fill:b[3],'fill-opacity':.07}));
      svg.appendChild(el('text',{x:L-6,y:(y(top)+y(bot))/2+4,class:'gh-axis','text-anchor':'end'},b[2]+' '+(b[0]?b[0]+'+':'<60')));
      if(b[0]>=lo&&b[0]>0)svg.appendChild(el('line',{x1:L,x2:W-R,y1:y(b[0]),y2:y(b[0]),class:'gh-grid'}));
    });
    svg.appendChild(el('text',{x:L,y:H-6,class:'gh-axis'},fmt(tmin)));
    svg.appendChild(el('text',{x:W-R,y:H-6,class:'gh-axis','text-anchor':'end'},fmt(tmax)));
    sites.forEach(function(s,i){
      var c=COLORS[i%COLORS.length], pts=s.points;
      if(pts.length>1)svg.appendChild(el('polyline',{points:pts.map(function(p){return x(p.t).toFixed(1)+','+y(p.score).toFixed(1)}).join(' '),fill:'none',stroke:c,'stroke-width':2,'stroke-linejoin':'round'}));
      pts.forEach(function(p){var dot=el('circle',{cx:x(p.t).toFixed(1),cy:y(p.score).toFixed(1),r:pts.length>40?2:3,fill:c});dot.appendChild(el('title',{},s.site+' · '+p.grade+' '+p.score+' · '+new Date(p.t*1000).toLocaleString()));svg.appendChild(dot)});
    });
    body.appendChild(svg);
    var leg=document.createElement('div');leg.className='gh-legend';
    sites.forEach(function(s,i){var last=s.points[s.points.length-1],first=s.points[0],diff=last.score-first.score;
      var item=document.createElement('span');var sw=document.createElement('i');sw.style.background=COLORS[i%COLORS.length];
      item.appendChild(sw);item.appendChild(document.createTextNode(s.site+' · now '+last.grade+' ('+last.score+')'+(s.points.length>1?' · '+(diff>0?'+':'')+diff+' over period':'')));leg.appendChild(item)});
    body.appendChild(leg);
  }
  function load(){fetch('/api/health-grades/history?days=30',{cache:'no-store'}).then(function(r){return r.json().then(function(d){if(!r.ok)throw Error(d.error||'failed');return d})}).then(draw).catch(function(e){var b=host.querySelector('.gh-body');b.textContent='History unavailable: '+e.message})}
  load();setInterval(load,300000);
  var btn=document.getElementById('iqRefresh');if(btn)btn.addEventListener('click',load);
})();
