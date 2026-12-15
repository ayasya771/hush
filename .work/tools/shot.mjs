import { chromium } from 'playwright-core';
import fs from 'node:fs';

const args = Object.fromEntries(process.argv.slice(2).map(a => { const i = a.indexOf('='); return [a.slice(0,i), a.slice(i+1)]; }));
const url = args.url;
const out = args.out;
const width = Number(args.width || 1440);
const height = Number(args.height || 900);
const fullPage = args.full !== 'false';
const scale = Number(args.scale || 1);
const browser = await chromium.launch({ executablePath: 'C:/Program Files/Google/Chrome/Application/chrome.exe', headless: true });
const context = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: scale, reducedMotion: args.motion === 'reduce' ? 'reduce' : 'no-preference' });
const page = await context.newPage();
const errors = [];
page.on('console', m => { if (m.type() === 'error') errors.push('console: ' + m.text()); });
page.on('pageerror', e => errors.push('pageerror: ' + e.message));
page.on('requestfailed', r => errors.push('requestfailed: ' + r.url() + ' ' + (r.failure()?.errorText || '')));
await page.goto(url, { waitUntil: 'networkidle' });
await page.evaluate(() => document.fonts.ready);
await page.waitForTimeout(Number(args.wait || 300));
if (args.scroll !== 'false' && fullPage) {
  const total = await page.evaluate(() => document.documentElement.scrollHeight);
  for (let y = 0; y < total; y += Math.floor(height * 0.75)) {
    await page.evaluate((y) => window.scrollTo(0, y), y);
    await page.waitForTimeout(160);
  }
  await page.waitForTimeout(900);
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(250);
} else {
  await page.waitForTimeout(900);
}
if (args.selector) { const el = page.locator(args.selector); await el.screenshot({ path: out }); }
else { await page.screenshot({ path: out, fullPage }); }
console.log(JSON.stringify({ out, errors, title: await page.title(), size: fs.statSync(out).size }));
await browser.close();