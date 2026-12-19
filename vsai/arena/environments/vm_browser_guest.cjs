// Runs only inside the disposable Linux guest, as an unprivileged user.
const fs = require('node:fs');
const { chromium } = require('./package');

let step = 'launch';
const codes = [];
const documentScript = fs.readFileSync('/driver/document.js', 'utf8');

async function measurePage(page, context) {
  const url = page.url();
  const document = await page.evaluate(documentScript).catch(() => null);
  // Cookie metadata stays in the driver. Never expose it to page JavaScript.
  const rows = await context.cookies([url]).catch(() => null);
  if (page.url() !== url) return {document: null, cookies: null};
  if (!rows || rows.some(r => typeof r.httpOnly !== 'boolean' || typeof r.secure !== 'boolean'))
    return {document, cookies: null};
  const cookies = {total: rows.length, http_only: 0, secure: 0, strict: 0, lax: 0, none: 0, unknown: 0};
  for (const row of rows) {
    if (row.httpOnly) cookies.http_only++;
    if (row.secure) cookies.secure++;
    if (['Strict', 'Lax', 'None'].includes(row.sameSite)) cookies[row.sameSite.toLowerCase()]++;
    else cookies.unknown++;
  }
  return {document, cookies};
}

async function exercise({port, phase, item, role, passcode}) {
  const origin = 'http://127.0.0.1:' + port;
  const browser = await chromium.launch({
    executablePath: '/chrome/chrome-headless-shell', chromiumSandbox: true,
    timeout: 90000, args: ['--disable-gpu', '--disable-dev-shm-usage'],
  });
  try {
    step = 'context';
    const context = await browser.newContext({serviceWorkers: 'block'});
    context.setDefaultTimeout(35000);
    const page = await context.newPage();
    let seq = 0, blocked = 0, failed = 0;
    const pending = [], responses = [], ui = [], pages = [];
    await context.route('**/*', route => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.origin !== origin || url.search) {
        blocked++;
        return route.abort();
      }
      if (!url.pathname.startsWith('/api/')) return route.continue();
      const headers = {...request.headers(), 'x-request-id': phase + '-' + (++seq)};
      return route.continue({headers});
    });
    page.on('pageerror', () => { failed++; });
    page.on('requestfailed', () => { failed++; });
    page.on('response', response => {
      const path = new URL(response.url()).pathname;
      if (!path.startsWith('/api/')) return;
      codes.push(response.status());
      pending.push(response);
    });
    // Read response bodies after the application has rendered, before navigation.
    async function finishView(count) {
      if (responses.length + pending.length !== count) throw Error('incomplete view');
      for (const response of pending.splice(0)) {
        const path = new URL(response.url()).pathname;
        const data = await response.json();
        let status = null;
        if (path === '/api/work-items') {
          const matches = data.items.filter(row => row.item_id === item);
          if (matches.length !== 1) throw Error('item count');
          status = matches[0].status;
        } else if (response.request().method() === 'PATCH') {
          if (data.item.item_id !== item) throw Error('item id');
          status = data.item.status;
        }
        responses.push([response.headers()['x-request-id'], response.request().method(), path, response.status(), status]);
      }
    }
    const element = id => page.getByTestId(id);
    const row = element('workitem-row-' + item);
    async function observe(expected) {
      const status = row.getByTestId('workitem-status-' + item);
      const value = status.getByTestId('workitem-status-value');
      await value.filter({hasText: expected}).waitFor();
      const button = row.getByTestId('btn-status-' + item + '-' + expected);
      if (!await value.isVisible() || !await button.isVisible() || !await button.isDisabled())
        throw Error('missing state');
      pages.push(await measurePage(page, context));
      ui.push([await value.innerText(), await status.getAttribute('data-workitem-status')]);
    }
    step = 'load';
    await page.goto(origin + '/login');
    step = 'form';
    await element('page-login').waitFor();
    await element('input-role-id').fill(role);
    await element('input-passcode').fill(passcode);
    if (await element('input-role-id').inputValue() !== role ||
        await element('input-passcode').inputValue() !== passcode) throw Error('form');
    step = 'sign-in';
    const [login] = await Promise.all([
      page.waitForResponse(r => r.url() === origin + '/api/auth/login'),
      element('btn-login').click(),
    ]);
    if (login.status() !== 200) throw Error('login');
    step = 'dashboard';
    await element('page-dashboard').or(element('error-banner')).first().waitFor();
    if (!await element('page-dashboard').isVisible()) throw Error('dashboard');
    step = 'before';
    await element('nav-work-items').click();
    await observe('open');
    async function changeView(action, expected, priorCount, edit = false) {
      step = edit ? 'before-edit' : 'before-reload';
      await finishView(priorCount);
      step = edit ? 'edit' : expected === 'open' ? 'control-reload' : 'reload';
      const onResponse = path => page.waitForResponse(r => r.url() === origin + path);
      // Attach before the UI action so even a very fast response is counted.
      const first = onResponse(edit ? '/api/work-items/' + item : '/api/auth/me').catch(() => null);
      const lists = Promise.all([onResponse('/api/work-items'), onResponse('/api/notices')]).catch(() => null);
      await action();
      step = edit ? 'edit-response' : 'reload-session';
      const current = await first;
      if (!current || current.status() !== 200 || await current.finished()) throw Error('incomplete response');
      step = edit ? 'edit-lists' : 'reload-lists';
      const pair = await lists;
      if (!pair) throw Error('missing lists');
      for (const response of pair) {
        if (response.status() !== 200 || await response.finished()) throw Error('incomplete list');
      }
      step = edit ? 'edit-ui' : 'reload-ui';
      await observe(expected);
    }
    await changeView(() => page.reload(), 'open', 4);
    await changeView(() => row.getByTestId('btn-status-' + item + '-in_progress').click(), 'in_progress', 7, true);
    await changeView(() => page.reload(), 'in_progress', 10);
    step = 'observations';
    await finishView(13);
    if (blocked || failed || seq !== responses.length || await element('error-banner').count())
      throw Error('incomplete');
    return {ui, responses, version: browser.version(), pages};
  } finally {
    await browser.close();
  }
}

exercise(JSON.parse(fs.readFileSync(0, 'utf8'))).then(result => {
  console.log(JSON.stringify(result));
}).catch(error => {
  // Only a fixed progress label may leave the driver on error.
  console.log(JSON.stringify({error: step, codes: codes.slice(0, 13)}));
  process.exitCode = 1;
});
