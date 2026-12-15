(() => {
  'use strict';
  const t = document.getElementById('theme-toggle');
  const h = document.documentElement;
  const m = window.matchMedia('(prefers-color-scheme: dark)');
  const a = (x) => { h.dataset.theme = x; t?.setAttribute('aria-label', x === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'); };
  const s = localStorage.getItem('theme');
  a(s || (m.matches ? 'dark' : 'light'));
  t?.addEventListener('click', () => { const n = h.dataset.theme === 'dark' ? 'light' : 'dark'; a(n); localStorage.setItem('theme', n); });
  m.addEventListener?.('change', e => localStorage.getItem('theme') || a(e.matches ? 'dark' : 'light'));

  const r = window.matchMedia('(prefers-reduced-motion: reduce)');
  const i = document.querySelectorAll('.reveal');
  if (r.matches || !('IntersectionObserver' in window)) { i.forEach(e => e.classList.add('is-in')); return; }
  const o = new IntersectionObserver(es => { es.forEach(e => { if (e.isIntersecting) { e.target.classList.add('is-in'); o.unobserve(e.target); } }); }, { rootMargin: '0px 0px -8% 0px', threshold: 0.12 });
  i.forEach(e => o.observe(e));
  r.addEventListener?.('change', e => { if (e.matches) { i.forEach(el => el.classList.add('is-in')); o.disconnect(); } });
})();