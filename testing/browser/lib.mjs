// Helpers shared by the flows. run.mjs sets the E2E_* variables.
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';
import { registerV1 } from './v1.mjs';

export const url = process.env.E2E_URL;
export const accounts = process.env.E2E_ACCOUNTS;
export const out = process.env.E2E_OUT;
export const password = 'correct-horse-battery-9';
/** The password of the items that `saveLogin` adds */
export const itemPassword = 'hunter2-x';
const flow = process.env.E2E_NAME;

// Requests for things we don't have, which the web vault copes with
const expected404 = [/\/api\/accounts\/subscription$/, /\/api\/organizations\/[^/]+\/two-factor$/];

export function check(ok, message) {
  if (!ok) throw Error(typeof message === 'string' ? message : JSON.stringify(message));
}

const sessions = [];
let where = 'start';

const quietSince = new Map();
/** Waits until the page has loaded its data. Lists that load again drop a selection or an open menu. */
export async function settle(page) {
  await page.waitForTimeout(200);
  for (const end = Date.now() + 5000; Date.now() < end && Date.now() - quietSince.get(page)() < 400; ) await page.waitForTimeout(50);
}

/** Opens a browser of its own. `log` collects everything that went wrong in it. */
export async function open() {
  const browser = await chromium.launch();
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 1000 } });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  // The tour of the vault can show up at any time
  const skipTour = page.getByRole('button', { name: /^skip$/i });
  await page.addLocatorHandler(skipTour, () => skipTour.click());
  const session = { browser, page, log: [], errors: [], token: null };
  // Nothing leaves this machine
  await context.route(
    (target) => target.hostname !== 'localhost',
    (route) => route.abort(),
  );
  page.on('request', (request) => {
    const authorization = request.headers().authorization;
    if (authorization && request.url().startsWith(`${url}/api/`)) session.token = authorization;
  });
  page.on('response', async (response) => {
    if (response.status() < 400) return;
    const target = response.url().replace(url, '').split('?')[0];
    const line = `${response.status()} ${response.request().method()} ${target} [${where}] ${await response.text().catch(() => '')}`.slice(
      0,
      300,
    );
    session.log.push(line);
    if (response.status() >= 500 || (response.status() === 404 && !expected404.some((known) => known.test(target))))
      session.errors.push(line);
  });
  page.on('console', (message) => {
    if (message.type() === 'error' && !/Failed to load resource/.test(message.text()))
      session.log.push(`console [${where}] ${message.text().slice(0, 300)}`);
  });
  const isApi = (request) => request.url().startsWith(`${url}/api/`);
  const busy = new Set();
  quietSince.set(page, () => (busy.size ? Infinity : last));
  let last = Date.now();
  const done = (request) => busy.delete(request) && (last = Date.now());
  page.on('request', (request) => isApi(request) && busy.add(request));
  page.on('requestfinished', done);
  page.on('requestfailed', done);
  sessions.push(session);
  return session;
}

export async function closeSession(session) {
  await session.browser.close();
  sessions.splice(sessions.indexOf(session), 1);
  finished.push(session);
}
const finished = [];

/** Runs one step of a flow. A failure ends the flow, with a screenshot of every open browser. */
export async function step(name, run) {
  where = name;
  try {
    await run();
    console.log(`ok   ${name}`);
  } catch (error) {
    console.log(`FAIL ${name}\n${String(error).slice(0, 3000)}`);
    for (const [i, { page, log }] of sessions.entries()) {
      const shot = path.join(out, `${flow}-${i}.png`);
      await page.screenshot({ path: shot }).catch(() => {});
      console.log(`browser ${i}: ${page.url()}\n  ${await visible(page)}\n  screenshot ${shot}\n  ${[...new Set(log)].join('\n  ')}`);
    }
    process.exit(1);
  }
}

/** Ends the flow. Server errors and unknown 404s fail it, even if the web vault hid them. */
export async function finish() {
  for (const session of [...sessions]) await closeSession(session);
  const errors = finished.flatMap((session) => session.errors);
  if (errors.length) console.log(`FAIL unexpected responses\n${errors.join('\n')}`);
  process.exit(errors.length ? 1 : 0);
}

/** Names of the controls on the screen, to see in a log what a failed step was looking at */
const visible = (page) =>
  page
    .evaluate(() => {
      const shown = (selector) => [...document.querySelectorAll(selector)].filter((e) => e.getClientRects().length);
      const scope = shown('bit-dialog,[bit-dialog],.cdk-overlay-pane').pop() || document.body;
      return shown('h1,h2,button,a,input,textarea,[role=menuitem],[role=option],[role=alert]')
        .filter((e) => scope.contains(e))
        .map((e) => `${e.tagName}:${(e.getAttribute('aria-label') || e.labels?.[0]?.innerText || e.innerText || '').trim().slice(0, 40)}`)
        .join(' | ')
        .slice(0, 2000);
    })
    .catch(String);

export async function poll(what, run) {
  const end = Date.now() + 10_000;
  for (;;) {
    const result = await run();
    if (result) return result;
    if (Date.now() > end) throw Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
}

// -- API and mail

export async function api(session, target) {
  const response = await session.page.request.get(`${url}/api${target}`, { headers: { authorization: session.token } });
  check(response.ok(), `GET ${target}: ${response.status()}`);
  return response.json();
}

export const encryptionVersion = async (session) =>
  (await api(session, '/accounts/profile')).accountKeys?.securityState?.securityVersion ?? 1;

/** Waits for a mail to an address, sent at or after `since` (from `Date.now()`) */
export const mail = (to, subject, since = 0) =>
  poll(`mail to ${to} about ${subject}`, () =>
    fs
      .readFileSync(path.join(out, 'mail.jsonl'), 'utf8')
      .split('\n')
      .slice(0, -1)
      .map((line) => JSON.parse(line))
      .findLast((m) => m.to.includes(to) && subject.test(m.subject) && m.time >= since),
  );

export async function mailCode(to, since) {
  const { text } = await mail(to, /code|two-step|verif/i, since);
  return text.match(/\b(\d{6})\b/)[1];
}

// -- Accounts

let accountCount = 0;
export const newEmail = (tag) => `${tag}-${process.pid}-${Date.now()}-${accountCount++}@example.com`;

/** Fills in a new password and its confirmation */
export async function fillNewPassword(scope, value) {
  const fields = scope.locator('input[type=password]');
  await fields.first().waitFor();
  await fields.nth(0).fill(value);
  await fields.nth(1).fill(value);
  await skipBreachCheck(scope);
}

/** The check for breached passwords asks a server on the internet */
export async function skipBreachCheck(scope) {
  const box = scope.getByLabel(/known data breaches/i);
  if (await box.count()) await box.uncheck({ force: true });
}

async function signup(page, email) {
  await page.goto(`${url}/#/signup`);
  await page.getByLabel(/email/i).first().fill(email);
  await page.getByLabel(/^name/i).fill('Tester');
  await page.getByRole('button', { name: /continue/i }).click();
  await fillNewPassword(page, password);
  await page.getByRole('button', { name: /create account/i }).click();
  await page.waitForURL(({ hash }) => /^#.(vault|setup|login)/.test(hash), { timeout: 20_000 });
}

export async function enterCredentials(page, email, secret) {
  await page.goto(`${url}/#/login`);
  await page.getByLabel(/email/i).first().fill(email);
  await page.getByRole('button', { name: /^continue/i }).click();
  await page.locator('input[type=password]').first().fill(secret);
  await page.getByRole('button', { name: /^log in$/i }).click();
}

const loggedIn = (page) => page.waitForURL(({ hash }) => /^#.(vault|setup)/.test(hash), { timeout: 20_000 });

/** Gets past the offer to install the extension, which only a new account sees */
async function reachVault(page) {
  if (/^#.setup/.test(new URL(page.url()).hash)) {
    await page.getByText('Add it later').click();
    await page.getByText(/skip to web app/i).click();
  }
  await goTo(page, 'vault');
}

const click = (locator, timeout) => locator.click({ timeout });
/** Clicks something that is only sometimes there */
export const clickIfShown = (locator, timeout = 2500) => click(locator, timeout).catch(() => {});

/** Logs in with a new browser. `code` returns the second factor. */
export async function login(email, secret = password, code) {
  const session = Object.assign(await open(), { email });
  const { page } = session;
  await enterCredentials(page, email, secret);
  if (code) {
    await page.waitForURL(/2fa/);
    await page
      .locator('input:not([type=checkbox])')
      .first()
      .fill(await code());
    await page
      .getByRole('button', { name: /continue|log in/i })
      .first()
      .click();
  }
  await loggedIn(page);
  await reachVault(page);
  return session;
}

/** Registers an account and logs in */
export async function newAccount(tag) {
  let session;
  await step(`register ${tag}`, async () => {
    const email = newEmail(tag);
    if (accounts === 'v1') {
      await registerV1(email, password);
      session = await login(email);
      return;
    }
    session = Object.assign(await open(), { email });
    await signup(session.page, email);
    if (/login/.test(session.page.url())) {
      await enterCredentials(session.page, email, password);
      await loggedIn(session.page);
    }
    await reachVault(session.page);
  });
  return session;
}

// -- The web vault

export const dialog = (page) => page.locator('bit-dialog,[bit-dialog]').last();
export const button = (scope, name) => scope.getByRole('button', { name });
export const menuItem = (page, name) => page.getByRole('menuitem', { name });
export const rowOf = (page, text) => page.getByRole('row').filter({ hasText: text });

/** Picks an entry from the menu of a row. The list can load again meanwhile, which closes the menu. */
export async function rowMenu(page, row, entry) {
  for (let attempt = 1; ; attempt++) {
    await row.getByRole('button').last().click();
    try {
      return await click(menuItem(page, entry).first(), 3000);
    } catch (error) {
      if (attempt === 3) throw error;
      await page.keyboard.press('Escape');
    }
  }
}

export async function closeDialogs(page) {
  for (let i = 0; i < 4 && (await dialog(page).count()); i++) {
    await click(button(dialog(page), /^close$/i).first(), 1000).catch(() => page.keyboard.press('Escape'));
    await page.waitForTimeout(250);
  }
}

/** Opens a page. Goes through the vault first, so that a page that is already open loads again. */
export async function goTo(page, target) {
  await closeDialogs(page);
  await page.goto(`${url}/#/vault`);
  await settle(page);
  if (target !== 'vault') await page.goto(`${url}/#/${target}`);
  await settle(page);
}

export async function saveLogin(page, name, fillMore = () => {}) {
  await button(page, /^(add|new)$/i)
    .first()
    .click();
  await menuItem(page, /^login/i).click();
  await dialog(page)
    .getByLabel(/item name/i)
    .fill(name);
  await dialog(page)
    .getByLabel(/^username/i)
    .fill('bob');
  await dialog(page)
    .getByLabel(/^password/i)
    .first()
    .fill(itemPassword);
  await fillMore();
  await button(dialog(page), /^save$/i).click();
  await page
    .getByText(/item (added|saved)/i)
    .first()
    .waitFor();
  await closeDialogs(page);
}

export const openItem = (page, name) => page.getByRole('button', { name, exact: true }).first().click();

/** Checks that the item in the open dialog still decrypts */
export async function checkOpenItem(page) {
  await button(dialog(page), /toggle visibility/i)
    .first()
    .click();
  const values = await dialog(page)
    .locator('input')
    .evaluateAll((inputs) => inputs.map((input) => input.value));
  check(values.includes(itemPassword), values);
  await closeDialogs(page);
}

export async function checkLogin(page, name) {
  await goTo(page, 'vault');
  await openItem(page, name);
  await checkOpenItem(page);
}

/** Changes the master password. This logs out every session. */
export async function changePassword(page, from, to, rotate = false) {
  await goTo(page, 'settings/security/password');
  const fields = page.locator('input[type=password]');
  await fields.nth(2).waitFor();
  await fields.nth(0).fill(from);
  await fields.nth(1).fill(to);
  await fields.nth(2).fill(to);
  await skipBreachCheck(page);
  if (rotate) {
    await page.getByLabel(/also rotate/i).check({ force: true });
    await clickIfShown(button(page, /^yes$/i));
  }
  await button(page, /change master password/i)
    .last()
    .click();
  if (rotate) {
    // Asks to trust the organizations and emergency contacts, if there are any
    const next = page.locator('a,button').filter({ hasText: /^\s*(trust|confirm|continue)\s*$/i });
    for (let i = 0; i < 4 && !/login/.test(page.url()); i++) await clickIfShown(next.last(), 1500);
  }
  await page.waitForURL(/#\/(login|lock)/, { timeout: 20_000 });
}

/** Turns on two-step login by email */
export async function enableEmailTwoFactor(session) {
  const { page, email } = session;
  await goTo(page, 'settings/security/two-factor');
  await button(
    page
      .getByRole('listitem')
      .or(page.locator('bit-item,li'))
      .filter({ hasText: /^\s*Email/i })
      .first(),
    /manage/i,
  ).click();
  await dialog(page).locator('input[type=password]').fill(password);
  await button(dialog(page), /continue/i).click();
  const send = button(dialog(page), /send email/i);
  await send.waitFor();
  const since = Date.now();
  await send.click();
  await dialog(page)
    .getByRole('textbox')
    .last()
    .fill(await mailCode(email, since));
  await button(dialog(page), /turn on|enable|save/i)
    .last()
    .click();
  await poll('two-step login to be on', async () => (await api(session, '/two-factor')).data.some((p) => p.type === 1 && p.enabled));
  await closeDialogs(page);
}
