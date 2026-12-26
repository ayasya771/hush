const root = document.documentElement;
const dark = matchMedia('(prefers-color-scheme: dark)');
const lights = document.getElementById('lights');

const isOff = () => root.dataset.lights ? root.dataset.lights === 'off' : dark.matches;

const show = () => {
  lights.textContent = isOff() ? 'Lights on' : 'Lights off';
  for (const meta of document.querySelectorAll('meta[name="theme-color"]')) meta.content = isOff() ? '#13261E' : '#DDE7DD';
};

lights.addEventListener('click', () => {
  const off = !isOff();
  root.dataset.lights = off ? 'off' : 'on';
  try { localStorage.setItem('hush-theme', off ? 'dark' : 'light'); } catch {}
  show();
});
dark.addEventListener('change', show);
show();

const ua = navigator.userAgent;
const system = ['Android', 'Windows', 'Linux', 'CrOS'].find(name => ua.includes(name));

const systems = {
  'windows-x64': ['Windows', 'for 64-bit PCs'],
  'windows-arm64': ['Windows', 'for ARM PCs'],
  'windows-x86': ['Windows', 'for 32-bit PCs'],
  'linux-x64': ['Linux', 'for Intel and AMD'],
  'linux-arm64': ['Linux', 'for ARM computers'],
  android: ['Android', 'for 64-bit Android 7 or newer'],
};

const offer = key => {
  const row = document.querySelector(`[data-for="${key}"]`);
  const get = document.getElementById('get');
  const help = document.getElementById('help');
  const [name, fit] = systems[key];
  document.querySelector('.yours')?.classList.remove('yours');
  row.classList.add('yours');
  const block = row.closest('.system');
  block.open = true;
  document.querySelector('.system').before(block);
  get.href = row.href;
  get.download = '';
  get.textContent = `Download for ${system === 'CrOS' ? 'ChromeOS' : name}`;
  document.getElementById('fit').textContent = `, ${row.textContent.match(/\d+ MB/)[0]}, ${fit}`;
  help.href = `#${key.split('-')[0]}`;
  help.textContent = 'Help and other files';
  if (key === 'android') document.getElementById('range').textContent = 'On Android, calls only work on the same Wi-Fi for now.';
};

if (system === 'Android') {
  offer('android');
} else if (system) {
  const family = system === 'Windows' ? 'windows' : 'linux';
  offer(`${family}-${/aarch64|arm64/i.test(ua) ? 'arm64' : 'x64'}`);
  navigator.userAgentData?.getHighEntropyValues(['architecture', 'bitness', 'wow64']).then(({ architecture, bitness, wow64 }) => {
    if (architecture === 'arm') offer(`${family}-arm64`);
    else if (family === 'windows' && bitness === '32' && !wow64) offer('windows-x86');
  });
} else if (/iPhone|iPad|Macintosh/.test(ua)) {
  document.getElementById('fit').append('. No iPhone, iPad or Mac version');
}
