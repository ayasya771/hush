import { chromium } from 'playwright-core';
const b = await chromium.launch({ executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe', headless:true });
const p = await b.newPage();
const errs=[]; p.on('console',m=>errs.push(m.text())); p.on('requestfailed',r=>errs.push('FAIL '+r.url()+' '+r.failure()?.errorText));
await p.goto('file:///D:/OneDrive/coding_files/my%20code/hush/.work/font-test.html');
await p.evaluate(()=>document.fonts.ready);
console.log(JSON.stringify({check: await p.evaluate(()=>document.fonts.check('40px BM')), errs, font: await p.evaluate(()=>getComputedStyle(document.body).fontFamily)}));
await b.close();