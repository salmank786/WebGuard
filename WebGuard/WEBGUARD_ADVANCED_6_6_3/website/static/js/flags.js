// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* WebGuard: country flag helper. Flags are bundled SVG files in /static/flags (named by lower-case ISO 3166-1 alpha-2
   code), so they work offline and on Windows, where flag emoji are not drawn. A flag shows the registry country of an IP
   block or the approximate location of an IP: it identifies infrastructure, never a person. Loaded before the other scripts. */
(function(){
const OK=/^[A-Za-z]{2}$/;
const esc=v=>String(v==null?'':v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
window.WGFlag={
 valid:c=>OK.test(c||''),
 url:c=>'/static/flags/'+String(c).toLowerCase()+'.svg',
 /* HTML string for use inside template literals; returns '' for a missing or invalid code. */
 html(code,name){if(!OK.test(code||''))return '';const c=String(code).toUpperCase();return `<img class="wg-flag" src="${esc(window.WGFlag.url(c))}" alt="${esc(c)}" title="${esc(name?name+' ('+c+')':c)}" data-c="${c}" width="18" height="12" loading="lazy">`},
 /* DOM element version. */
 el(code,name){if(!OK.test(code||''))return null;const c=String(code).toUpperCase();const i=document.createElement('img');i.className='wg-flag';i.src=window.WGFlag.url(c);i.alt=c;i.title=name?name+' ('+c+')':c;i.dataset.c=c;i.width=18;i.height=12;i.loading='lazy';return i}
};
/* A missing flag file falls back to the plain two-letter code (error events do not bubble, so listen in the capture phase). */
document.addEventListener('error',ev=>{const t=ev.target;if(t&&t.classList&&t.classList.contains('wg-flag'))t.replaceWith(document.createTextNode(t.dataset.c||''))},true);
})();
