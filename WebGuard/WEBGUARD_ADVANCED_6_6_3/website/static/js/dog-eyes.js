// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* CyberDog eyes: a read-only indicator driven by the existing Live Attack endpoint.
   calm (green) = watcher active, nothing in the last 5 min · watch (amber) = attacks in the last hour or low/medium activity
   alert (pink, pulsing) = high-severity activity in the last 5 min · idle (grey, no blink) = watcher off or data unavailable. */
(function(){
const root=document.documentElement;
const logos=[...document.querySelectorAll('.wg-dog,.inv-dog')];
const NAMES={calm:'Calm: log watcher active, no recent attacks',watch:'Watch: attacks seen in the last hour',alert:'Alert: high-severity attacks in the last 5 minutes',idle:'Idle: log watcher off or no data'};
function mood(d){
 if(!d||!d.enabled)return 'idle';
 const evs=Array.isArray(d.events)?d.events:[];
 const recentHigh=evs.some(e=>e&&e.severity==='high'&&!e.replay&&d.now-Number(e.ts||0)<=300);
 if(recentHigh)return 'alert';
 if((d.last_5_min||0)>0||(d.last_hour||0)>0)return 'watch';
 return 'calm';
}
function apply(m){root.setAttribute('data-dog-mood',m);logos.forEach(l=>l.setAttribute('aria-label','CyberDog mascot. '+NAMES[m]));const h=document.querySelector('.wg-brandrow');if(h)h.title=NAMES[m]}
async function tick(){
 if(document.hidden)return;
 try{const r=await fetch('/api/attack-logs/live?since=0',{cache:'no-store'});apply(r.ok?mood(await r.json()):'idle')}catch(e){apply('idle')}
}
apply('idle');tick();setInterval(tick,20000);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)tick()});
window.__dogMood=mood;   // exposed for tests
})();
