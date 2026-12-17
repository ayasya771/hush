(() => {
  'use strict';

  const root = document.documentElement;
  const toggle = document.getElementById('theme-toggle');
  const themeColor = document.getElementById('theme-color');
  const setTheme = (dark, save = false) => {
    root.dataset.theme = dark ? 'dark' : 'light';
    toggle?.setAttribute('aria-label', `Switch to ${dark ? 'light' : 'dark'} mode`);
    toggle?.setAttribute('aria-pressed', dark);
    themeColor?.setAttribute('content', dark ? '#161411' : '#F4F0E7');
    if (save) try { localStorage.setItem('hush-theme', dark ? 'dark' : 'light'); } catch {}
  };
  setTheme(root.dataset.theme === 'dark');
  toggle?.addEventListener('click', () => setTheme(root.dataset.theme !== 'dark', true));

  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  if (reduced.matches || !('IntersectionObserver' in window)) return;

  const targets = document.querySelectorAll('.section-head,.step,.steps-close,.verify-note,.app-plate,.door-plate,.fact,.dl-head,.dl-row,.footer-top,.footer-bottom');
  const groupCounts = new Map();
  for (const el of targets) {
    el.classList.add('reveal');
    const group = el.closest('.steps,.facts,.dl-group');
    if (!group) continue;
    const i = groupCounts.get(group) ?? 0;
    groupCounts.set(group, i + 1);
    if (i > 0 && i < 5) el.style.setProperty('--delay', `${i * 70}ms`);
  }

  const obs = new IntersectionObserver(entries => {
    for (const e of entries) if (e.isIntersecting) { e.target.classList.add('is-in'); obs.unobserve(e.target); }
  }, { threshold: 0.05 });
  for (const el of targets) obs.observe(el);

  reduced.addEventListener?.('change', e => {
    if (e.matches) { for (const el of targets) el.classList.add('is-in'); obs.disconnect(); }
  });
})();