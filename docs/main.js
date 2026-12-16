(() => {
  'use strict';

  const root = document.documentElement;
  const toggle = document.getElementById('theme-toggle');
  const themeColor = document.getElementById('theme-color');
  const dark = root.dataset.theme === 'dark';
  const setTheme = (theme, save = false) => {
    const d = theme === 'dark';
    root.dataset.theme = d ? 'dark' : 'light';
    toggle?.setAttribute('aria-label', `Switch to ${d ? 'light' : 'dark'} mode`);
    toggle?.setAttribute('aria-pressed', d);
    themeColor?.setAttribute('content', d ? '#161411' : '#F4F0E7');
    if (save) try { localStorage.setItem('hush-theme', theme); } catch {}
  };
  setTheme(dark ? 'dark' : 'light');
  toggle?.addEventListener('click', () => setTheme(root.dataset.theme === 'dark' ? 'light' : 'dark', true));

  const targets = [...document.querySelectorAll('.section-head,.step,.steps-close,.verify-note,.app-plate,.door-plate,.fact,.privacy-note,.dl-head,.dl-row,.dl-foot,.download-notes,.footer-top,.footer-bottom')];
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  if (reduced.matches || !('IntersectionObserver' in window)) return;

  const groups = new Map();
  for (const el of targets) {
    const g = el.closest('.steps,.facts,.dl-group');
    if (g) {
      if (!groups.has(g)) groups.set(g, []);
      groups.get(g).push(el);
    }
    el.classList.add('reveal');
  }
  for (const [, els] of groups) {
    for (let i = 1; i < els.length && i < 5; i++) els[i].style.setProperty('--delay', `${i * 70}ms`);
  }

  const obs = new IntersectionObserver(entries => {
    for (const e of entries) if (e.isIntersecting) { e.target.classList.add('is-in'); obs.unobserve(e.target); }
  }, { threshold: 0.05 });
  targets.forEach(el => obs.observe(el));

  reduced.addEventListener?.('change', e => {
    if (e.matches) { targets.forEach(el => el.classList.add('is-in')); obs.disconnect(); }
  });
})();