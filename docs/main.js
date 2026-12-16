(() => {
  'use strict';

  // Theme: light by default; only an explicit choice is remembered.
  const root = document.documentElement;
  const toggle = document.getElementById('theme-toggle');
  const themeColor = document.getElementById('theme-color');
  const setTheme = (theme, save = false) => {
    const dark = theme === 'dark';
    root.dataset.theme = dark ? 'dark' : 'light';
    toggle?.setAttribute('aria-label', `Switch to ${dark ? 'light' : 'dark'} mode`);
    toggle?.setAttribute('aria-pressed', String(dark));
    themeColor?.setAttribute('content', dark ? '#161411' : '#F4F0E7');
    if (save) try { localStorage.setItem('hush-theme', theme); } catch {}
  };
  setTheme(root.dataset.theme === 'dark' ? 'dark' : 'light');
  toggle?.addEventListener('click', () => setTheme(root.dataset.theme === 'dark' ? 'light' : 'dark', true));

  // Fade content in as it reaches the viewport. Without JS, everything stays visible.
  const targets = document.querySelectorAll('.section-head, .step, .steps-close, .verify-note, .app-plate, .door-plate, .fact, .privacy-note, .dl-head, .dl-row, .dl-foot, .download-notes, .footer-top, .footer-bottom');
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  if (reduced.matches || !('IntersectionObserver' in window)) return;

  targets.forEach(el => {
    const group = el.closest('.steps, .facts, .dl-group');
    if (group) {
      const position = [...group.children].indexOf(el);
      if (position > 0) el.style.setProperty('--delay', `${Math.min(position, 4) * 70}ms`);
    }
    el.classList.add('reveal');
  });

  const observer = new IntersectionObserver(entries => entries.forEach(entry => {
    if (entry.isIntersecting) {
      entry.target.classList.add('is-in');
      observer.unobserve(entry.target);
    }
  }), { threshold: 0.05 });
  targets.forEach(el => observer.observe(el));

  reduced.addEventListener?.('change', event => {
    if (event.matches) {
      targets.forEach(el => el.classList.add('is-in'));
      observer.disconnect();
    }
  });
})();