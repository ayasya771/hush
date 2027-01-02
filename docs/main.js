const root = document.documentElement;
root.classList.add('js');
try { root.dataset.lights = { dark: 'off', light: 'on' }[localStorage.getItem('hush-theme')] ?? ''; } catch {}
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
for (const part of document.querySelectorAll('.film-frame, .street > div')) seen.observe(part);

const frame = document.querySelector('.film-frame');
const film = frame?.querySelector('.film');
if (frame && film) {
  film.controls = false;
  const below = frame.closest('section')?.nextElementSibling?.querySelector('h2, h3, p, div');
  const [toggleBtn, soundBtn] = frame.querySelectorAll('.film-controls button');
  let pausedByUser = false;
  let raf = 0;

  const paint = () => {
    frame.classList.toggle('is-paused', film.paused);
    frame.classList.toggle('is-audible', !film.muted);
    toggleBtn.setAttribute('aria-pressed', !film.paused);
    toggleBtn.setAttribute('aria-label', film.paused ? 'Play film' : 'Pause film');
    soundBtn.setAttribute('aria-pressed', !film.muted);
  };

  const sync = () => {
    raf = 0;
    const vh = innerHeight, r = frame.getBoundingClientRect(), n = below?.getBoundingClientRect();
    if (r.bottom <= 0 || r.top >= vh) pausedByUser = false;
    const vis = (Math.min(r.bottom, vh) - Math.max(r.top, 0)) / (r.height || 1);
    const small = r.height < vh * .35;
    const past = n && n.top <= vh * .56 && (r.top <= (small ? 24 : vh * .12) || r.bottom <= vh * .34);
    const want = !still.matches && !document.hidden && !pausedByUser && vis >= (film.paused ? .52 : .38) && !past;
    if (want && film.paused) film.play().catch(() => {});
    else if (!want && !film.paused) film.pause();
  };

  const queue = () => { raf ||= requestAnimationFrame(sync); };
  const toggle = () => {
    pausedByUser = !film.paused;
    if (film.paused) film.play().catch(() => {});
    else film.pause();
  };
  toggleBtn.addEventListener('click', toggle);
  film.addEventListener('click', toggle);
  soundBtn.addEventListener('click', () => { film.muted = !film.muted; });
  for (const e of ['play', 'pause', 'volumechange']) film.addEventListener(e, paint);
  const io = new IntersectionObserver(queue, { threshold: [0, .4, .55, 1] });
  io.observe(frame);
  if (below) io.observe(below);
  for (const e of ['scroll', 'resize', 'pageshow']) addEventListener(e, queue, { passive: true });
  document.addEventListener('visibilitychange', queue);
  still.addEventListener('change', queue);
  paint();
  sync();
}

const hero = document.querySelector('.hero');
hero?.addEventListener('pointermove', ({ pointerType, clientX }) => {
  if (pointerType === 'mouse') hero.style.setProperty('--mx', (clientX / innerWidth - .5).toFixed(3));
});
hero?.addEventListener('pointerleave', () => hero.style.removeProperty('--mx'));
