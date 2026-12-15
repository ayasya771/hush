import { chromium } from 'playwright-core';
const base = 'http://127.0.0.1:8787/';
const browser = await chromium.launch({ executablePath: 'C:/Program Files/Google/Chrome/Application/chrome.exe', headless: true });
const report = {};

// 1. Network + local links + anchors + images
{
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  const failed = [];
  page.on('response', r => { if (r.status() >= 400) failed.push(r.status() + ' ' + r.url()); });
  page.on('requestfailed', r => failed.push('FAIL ' + r.url()));
  await page.goto(base, { waitUntil: 'networkidle' });
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(1200);
  const data = await page.evaluate(async () => {
    const anchors = [...document.querySelectorAll('a[href^="#"]')].map(a => ({ href: a.getAttribute('href'), exists: !!document.querySelector(a.getAttribute('href')) }));
    const links = [...document.querySelectorAll('a[href]')].map(a => ({ href: a.href, download: a.hasAttribute('download'), text: (a.innerText || '').trim().replace(/\s+/g, ' ').slice(0, 80) }));
    const imgs = [...document.images].map(i => ({ src: i.currentSrc.split('/').slice(-2).join('/'), ok: i.complete && i.naturalWidth > 0, w: i.naturalWidth, h: i.naturalHeight }));
    const fonts = [...document.fonts].map(f => ({ family: f.family, weight: f.weight, style: f.style, status: f.status }));
    return { title: document.title, h1: document.querySelector('h1').innerText, anchors, links, imgs, fonts, sections: [...document.querySelectorAll('main > section')].map(s => s.id) };
  });
  const local = [];
  for (const l of data.links.filter(l => l.download)) {
    const res = await page.request.get(l.href);
    local.push({ href: l.href.split('/').slice(-1)[0], status: res.status(), bytes: (await res.body()).length });
  }
  report.desktop = { failed, local, anchorsBad: data.anchors.filter(a => !a.exists), imgsBad: data.imgs.filter(i => !i.ok), fonts: data.fonts.filter(f => f.status !== 'loaded'), title: data.title, h1: data.h1, linkCount: data.links.length, sections: data.sections };
  await ctx.close();
}

// 2. No JS
{
  const ctx = await browser.newContext({ javaScriptEnabled: false, viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  await page.goto(base, { waitUntil: 'load' });
  await page.waitForTimeout(500);
  const hidden = await page.evaluate(() => [...document.querySelectorAll('.reveal')].filter(el => getComputedStyle(el).opacity !== '1').length);
  report.noJs = { revealHidden: hidden, textLength: (await page.locator('body').innerText()).length };
  await ctx.close();
}

// 3. Reduced motion
{
  const ctx = await browser.newContext({ reducedMotion: 'reduce', viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  await page.goto(base, { waitUntil: 'networkidle' });
  await page.waitForTimeout(400);
  const state = await page.evaluate(() => ({ hidden: [...document.querySelectorAll('.reveal')].filter(el => getComputedStyle(el).opacity !== '1').length, heroAnim: getComputedStyle(document.querySelector('.hero-title')).animationName }));
  report.reducedMotion = state;
  await ctx.close();
}

// 4. Keyboard focus order & first focus styles
{
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  await page.goto(base, { waitUntil: 'networkidle' });
  await page.waitForTimeout(1300);
  const order = [];
  for (let i = 0; i < 12; i++) {
    await page.keyboard.press('Tab');
    const info = await page.evaluate(() => { const el = document.activeElement; const cs = getComputedStyle(el); return { tag: el.tagName, text: (el.innerText || el.getAttribute('aria-label') || '').trim().replace(/\s+/g, ' ').slice(0, 40), outline: cs.outlineStyle + ' ' + cs.outlineWidth + ' ' + cs.outlineColor }; });
    order.push(info);
  }
  report.tabOrder = order;
  await ctx.close();
}

// 5. File protocol
{
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('requestfailed', r => errors.push('FAIL ' + r.url()));
  await page.goto('file:///D:/OneDrive/coding_files/my%20code/hush/landing/index.html', { waitUntil: 'load' });
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(800);
  const fontState = await page.evaluate(() => ({ displayLoaded: document.fonts.check('500 40px "Bodoni Moda"'), italicLoaded: document.fonts.check('italic 40px "Bodoni Moda"'), textLoaded: document.fonts.check('400 16px Manrope'), monoLoaded: document.fonts.check('500 12px "IBM Plex Mono"') }));
  report.fileProtocol = { errors, fontState };
  await ctx.close();
}

console.log(JSON.stringify(report, null, 2));
await browser.close();