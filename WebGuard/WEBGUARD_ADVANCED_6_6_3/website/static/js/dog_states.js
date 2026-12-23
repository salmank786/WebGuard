// Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
/* Adds the scan line and alert badge to the CyberDog logos. The line runs while a crawl is in progress. */
(() => {
  const dogs = [...document.querySelectorAll('.wg-dog, .inv-dog')];
  dogs.forEach(d => d.insertAdjacentHTML('beforeend',
    '<path class="dog-scan" d="M26 30H94"/><g class="dog-bang"><circle cx="100" cy="22" r="13"/><text x="100" y="28">!</text></g>'));
  const run = document.getElementById('run');
  if (!run) return;
  const sync = () => dogs.forEach(d => d.classList.toggle('dog-scanning', run.disabled));
  new MutationObserver(sync).observe(run, { attributes: true, attributeFilter: ['disabled'] });
  sync();
})();
