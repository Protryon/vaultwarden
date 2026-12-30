import crypto from 'node:crypto';
import { api, button, changePassword, check, checkLogin, closeSession, dialog, finish, goTo, login } from '../lib.mjs';
import { newAccount, password, poll, saveLogin, step, url } from '../lib.mjs';

let user = await newAccount('security');
const { email } = user;

function totp(secret, offset = 0) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...secret.replace(/\s|=/g, '').toUpperCase()].map((c) => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + offset));
  const hash = crypto.createHmac('sha1', key).update(counter).digest();
  return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1e6).padStart(6, '0');
}
const authenticatorOn = async () => (await api(user, '/two-factor')).data.some((provider) => provider.type === 0 && provider.enabled);
async function openAuthenticator() {
  await goTo(user.page, 'settings/security/two-factor');
  await user.page
    .getByRole('listitem')
    .filter({ hasText: /authenticator app/i })
    .getByRole('button')
    .first()
    .click();
  await dialog(user.page).locator('input[type=password]').fill(password);
  await button(dialog(user.page), /continue/i).click();
}

let secret;
await step('turn on an authenticator app', async () => {
  const { page } = user;
  await openAuthenticator();
  const key = /([A-Z2-7]{4}\s?){8}/i;
  await dialog(page).getByText(key).first().waitFor();
  secret = (await dialog(page).innerText()).match(key)[0];
  await dialog(page).locator('input').last().fill(totp(secret));
  await button(dialog(page), /turn on|enable/i).click();
  await poll('the authenticator to be on', authenticatorOn);
});
// A code can't be used twice, so this takes the next one
await step('log in with a code', async () => closeSession(await login(email, password, () => totp(secret, 1))));
await step('turn off the authenticator app', async () => {
  await openAuthenticator();
  await button(dialog(user.page), /turn off|disable/i).click();
  await button(user.page, /^yes$/i).click();
  await poll('the authenticator to be off', async () => !(await authenticatorOn()));
});
await step('add a login', async () => {
  await goTo(user.page, 'vault');
  await saveLogin(user.page, 'Login');
});
await step('list the devices', async () => {
  await goTo(user.page, 'settings/security/device-management');
  await user.page
    .getByText(/current session/i)
    .first()
    .waitFor();
});

const changed = 'new-horse-battery-10';
const again = async (secret) => {
  await closeSession(user);
  user = await login(email, secret);
  await checkLogin(user.page, 'Login');
};
await step('change the password', async () => {
  await changePassword(user.page, password, changed);
  await again(changed);
});
await step('change the KDF settings', async () => {
  const { page } = user;
  await goTo(page, 'settings/security/security-keys');
  await page.locator('input[type=number]').first().fill('650000');
  await button(page, /update.*(encryption|kdf)|change kdf|update settings/i)
    .first()
    .click();
  await dialog(page).locator('input[type=password]').fill(changed);
  const saved = page.waitForResponse((r) => r.request().method() === 'POST' && r.url().endsWith('/api/accounts/kdf'));
  await button(dialog(page), /update/i).click();
  check((await saved).ok(), `saving: ${(await saved).status()}`);
  await again(changed);
  const response = await user.page.request.post(`${url}/identity/accounts/prelogin`, { data: { email } });
  check((await response.json()).kdfIterations === 650_000, 'the iterations did not change');
});
await step('rotate the encryption key', async () => {
  await changePassword(user.page, changed, password, true);
  await again(password);
});
await finish();
