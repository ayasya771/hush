const root = document.documentElement;
const dark = matchMedia('(prefers-color-scheme: dark)');
const lights = document.getElementById('lights');

const isOff = () => root.dataset.lights ? root.dataset.lights === 'off' : dark.matches;

const show = () => {
  lights.textContent = isOff() ? 'Lights on' : 'Lights off';
  for (const meta of document.querySelectorAll('meta[name="theme-color"]')) meta.content = isOff() ? '#13261E' : '#DDE7DD';
};

const flip = () => {
  const off = !isOff();
  root.dataset.lights = off ? 'off' : 'on';
  try { localStorage.setItem('hush-theme', off ? 'dark' : 'light'); } catch {}
  show();
};

const still = matchMedia('(prefers-reduced-motion: reduce)');

let latest;

lights.addEventListener('click', () => {
  if (still.matches || !document.startViewTransition) return flip();
  const box = lights.getBoundingClientRect();
  root.style.setProperty('--px', `${box.x + box.width / 2}px`);
  root.style.setProperty('--py', `${box.y + box.height / 2}px`);
  root.classList.add('switching');
  const turn = latest = document.startViewTransition(flip);
  turn.finished.finally(() => turn === latest && root.classList.remove('switching')).catch(() => {});
});
dark.addEventListener('change', show);
show();
addEventListener('pageshow', event => {
  if (!event.persisted) return;
  try { root.dataset.lights = { dark: 'off', light: 'on' }[localStorage.getItem('hush-theme')] ?? ''; } catch {}
  show();
});

const ua = navigator.userAgent;
const ipad = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1);
const system = ipad ? undefined : ['Android', 'Macintosh', 'Windows', 'Linux', 'CrOS'].find(name => ua.includes(name));

const offer = key => {
  const row = document.querySelector(`[data-for="${key}"]`);
  if (!row) return;
  document.querySelector('.yours')?.classList.remove('yours');
  row.classList.add('yours');
  const block = row.closest('.system');
  block.open = true;
  document.querySelector('.system').before(block);
};

if (system === 'Android') {
  offer('android');
} else if (system === 'Macintosh') {
  offer('macos-arm64');
  navigator.userAgentData?.getHighEntropyValues(['architecture']).then(({ architecture }) => {
    if (architecture === 'x86') document.querySelector('[data-for="macos-arm64"]')?.classList.remove('yours');
  });
} else if (system) {
  const family = system === 'Windows' ? 'windows' : 'linux';
  offer(`${family}-${/aarch64|arm64/i.test(ua) ? 'arm64' : 'x64'}`);
  navigator.userAgentData?.getHighEntropyValues(['architecture', 'bitness', 'wow64']).then(({ architecture, bitness, wow64 }) => {
    if (architecture === 'arm') offer(`${family}-arm64`);
    else if (family === 'windows' && bitness === '32' && !wow64) offer('windows-x86');
  });
}

addEventListener('click', event => {
  const control = event.target.closest('.button, #lights');
  if (!control || !event.isTrusted || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || still.matches) return;
  event.preventDefault();
  event.stopPropagation();
  if (control.classList.contains('pressed')) return;
  control.classList.add('pressed');
  setTimeout(() => {
    control.classList.remove('pressed');
    control.click();
  }, control === lights ? 150 : 250);
}, true);

const seen = new IntersectionObserver(entries => {
  for (const { isIntersecting, target } of entries) {
    if (!isIntersecting) continue;
    target.classList.add('seen');
    seen.unobserve(target);
  }
}, { threshold: .35 });
for (const part of document.querySelectorAll('.corridor li, .verify, .street > div')) seen.observe(part);

const hero = document.querySelector('.hero');
hero?.addEventListener('pointermove', ({ pointerType, clientX }) => {
  if (pointerType === 'mouse') hero.style.setProperty('--mx', (clientX / innerWidth - .5).toFixed(3));
});
hero?.addEventListener('pointerleave', () => hero.style.removeProperty('--mx'));
