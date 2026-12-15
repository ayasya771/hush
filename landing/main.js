(() => {
  'use strict';

  const reduces = window.matchMedia('(prefers-reduced-motion: reduce)');
  const items = Array.from(document.querySelectorAll('.reveal'));

  if (reduces.matches || !('IntersectionObserver' in window)) {
    items.forEach((el) => el.classList.add('is-in'));
    return;
  }

  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (entry.isIntersecting) {
        entry.target.classList.add('is-in');
        observer.unobserve(entry.target);
      }
    }
  }, { rootMargin: '0px 0px -8% 0px', threshold: 0.12 });

  items.forEach((el) => observer.observe(el));

  // If the visitor changes their motion preference, show everything at once.
  reduces.addEventListener?.('change', (event) => {
    if (event.matches) {
      items.forEach((el) => el.classList.add('is-in'));
      observer.disconnect();
    }
  });
})();
