// Two-step login with a security key, which Chromium simulates
import { api, button, check, dialog, enterCredentials, finish, goTo, newAccount, password, step, url } from '../lib.mjs';

const user = await newAccount('keys');
const { page, email } = user;
const devtools = await page.context().newCDPSession(page);
await devtools.send('WebAuthn.enable');
const addAuthenticator = async () => {
  const options = { protocol: 'ctap2', transport: 'usb', automaticPresenceSimulation: true };
  return (await devtools.send('WebAuthn.addVirtualAuthenticator', { options })).authenticatorId;
};

const provider = async () => (await api(user, '/two-factor')).data.find(({ type }) => type === 7);
let verification;
async function openSettings() {
  await goTo(page, 'settings/security/two-factor');
  await page
    .getByRole('listitem')
    .filter({ hasText: /passkey|webauthn|security key/i })
    .getByRole('button', { name: /manage/i })
    .first()
    .click();
  await dialog(page).locator('input[type=password]').fill(password);
  const loaded = page.waitForResponse(`${url}/api/two-factor/get-webauthn`);
  await button(dialog(page), /continue/i).click();
  verification = (await (await loaded).json()).userVerificationToken;
  await button(dialog(page), /read (security )?key/i).waitFor();
}
async function addKey(name) {
  await dialog(page).getByLabel(/^name/i).fill(name);
  await button(dialog(page), /read (security )?key/i).click();
  const saved = page.waitForResponse((r) => r.request().method() === 'PUT' && r.url() === `${url}/api/two-factor/webauthn`);
  await button(dialog(page), /^(save|turn on)/i).click();
  check((await saved).ok(), `adding ${name}: ${(await saved).status()}`);
  return (await saved).json();
}

const removeKey = ({ id }) =>
  page.request.delete(`${url}/api/two-factor/webauthn`, {
    headers: { authorization: user.token },
    data: { id, userVerificationToken: verification },
  });
/** Logs in again. The page asks for the key by itself, and the simulated one answers right away. */
async function logInAgain(withKey) {
  await page.goto('about:blank');
  await page.goto(url);
  await page.evaluate(() => (localStorage.clear(), sessionStorage.clear()));
  let asked = false;
  const onNavigation = () => (asked ||= /2fa/.test(page.url()));
  page.on('framenavigated', onNavigation);
  await enterCredentials(page, email, password);
  await page.waitForURL(({ hash }) => /^#.(vault|setup)/.test(hash), { timeout: 20_000 });
  page.off('framenavigated', onNavigation);
  check(asked === withKey, `asked for a key: ${asked}`);
}

let first;
let authenticator;
await step('add a security key', async () => {
  authenticator = await addAuthenticator();
  await openSettings();
  const { keys } = await addKey('First');
  check(keys.length === 1 && (await provider()).enabled, keys);
  first = keys[0];
});
await step('the last key can not be removed', async () => {
  const response = await removeKey(first);
  check(response.status() === 400 && /last key/.test(await response.text()), `status ${response.status()}`);
  check((await provider()).enabled, 'security keys are off');
});
await step('log in with the key', () => logInAgain(true));
await step('replace the key with another one', async () => {
  await devtools.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: authenticator });
  await addAuthenticator();
  await openSettings();
  const { keys } = await addKey('Second');
  check(keys.length === 2, keys);
  const response = await removeKey(first);
  check(response.ok(), `status ${response.status()}`);
  const left = (await response.json()).keys;
  check(left.length === 1 && left[0].name === 'Second', left);
});
await step('log in with the new key', () => logInAgain(true));
await step('turn security keys off', async () => {
  await openSettings();
  await button(dialog(page), /deactivate all keys/i).click();
  const done = page.waitForResponse((r) => r.request().method() !== 'GET' && r.url().includes('/two-factor/'));
  await button(page, /^yes$/i).click();
  check((await done).ok(), `status ${(await done).status()}`);
  check(!(await provider())?.enabled, 'still on');
});
await step('log in without a key', () => logInAgain(false));
await finish();
