import fs from 'node:fs';
import path from 'node:path';
import { accounts, api, button, check, checkLogin, closeDialogs, closeSession, dialog, finish, goTo, menuItem } from '../lib.mjs';
import { newAccount, open, openItem, out, password, poll, rowMenu, rowOf, saveLogin, step } from '../lib.mjs';

const user = await newAccount('personal');
const { page } = user;
const file = { name: 'note.txt', mimeType: 'text/plain', buffer: Buffer.from('attached-text') };
const content = async (scope, name) => {
  const [download] = await Promise.all([scope.waitForEvent('download'), name.click()]);
  return fs.readFileSync(await download.path(), 'utf8');
};

await step('add a folder', async () => {
  await button(page, /^add$/i).click();
  await menuItem(page, /folder/i).click();
  await dialog(page).getByLabel(/name/i).first().fill('Work');
  await button(dialog(page), /save/i).click();
  await page.getByText('Work').first().waitFor();
});
await step('add a login', async () => {
  await saveLogin(page, 'Login');
  await checkLogin(page, 'Login');
});
await step('edit it', async () => {
  await openItem(page, 'Login');
  await button(dialog(page), /^edit/i).click();
  await dialog(page)
    .getByLabel(/item name/i)
    .fill('Renamed');
  await button(dialog(page), /^save$/i).click();
  await page.getByText('Renamed').first().waitFor();
  await checkLogin(page, 'Renamed');
});
await step('attach a file', async () => {
  await openItem(page, 'Renamed');
  await button(dialog(page), /^edit/i).click();
  await button(dialog(page), /attachments/i).click();
  await page.locator('input[type=file]').setInputFiles(file);
  await button(dialog(page), /upload/i).click();
  await poll('the attachment', async () => (await api(user, '/ciphers')).data[0].attachments?.length === 1);
  await goTo(page, 'vault');
  await openItem(page, 'Renamed');
  const text = await content(page, button(dialog(page), /download/i).first());
  check(text === 'attached-text', text);
});
await step('trash and restore', async () => {
  await button(dialog(page), /^delete/i).click();
  await button(page, /^yes$/i).click();
  await poll('the item to be in the trash', async () => (await api(user, '/ciphers')).data[0].deletedDate);
  await goTo(page, 'vault?type=trash');
  await openItem(page, 'Renamed');
  await button(dialog(page), /^restore/i).click();
  await poll('the item to be restored', async () => !(await api(user, '/ciphers')).data[0].deletedDate);
  await checkLogin(page, 'Renamed');
});

async function createSend(type, name, fill) {
  await goTo(page, 'sends');
  await page
    .locator('button')
    .filter({ hasText: /^\s*Create\s*$/ })
    .first()
    .click();
  await menuItem(page, type).click();
  await dialog(page).getByLabel(/name/i).first().fill(name);
  const count = (await api(user, '/sends')).data.length;
  await fill();
  await button(dialog(page), /^(save|create)/i).click();
  await poll('the Send', async () => (await api(user, '/sends')).data.length === count + 1);
}
async function visit(name) {
  await goTo(page, 'sends');
  await rowMenu(page, rowOf(page, name), /copy.*link/i);
  const visitor = await open();
  await visitor.page.goto(await page.evaluate(() => navigator.clipboard.readText()));
  return visitor;
}
await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
await step('send a text with a password', async () => {
  await createSend(/text/i, 'Text', async () => {
    await dialog(page).locator('textarea').first().fill('the secret text');
    await dialog(page)
      .getByLabel(/who can view/i)
      .click();
    await page.getByRole('option', { name: /password/i }).click();
    await dialog(page).locator('input[formcontrolname=password]').fill('sendpw');
  });
  const visitor = await visit('Text');
  const field = visitor.page.locator('input[type=password]');
  const submit = button(visitor.page, /continue|view/i);
  const text = visitor.page.locator('textarea').first();
  await field.fill('wrong');
  await submit.click();
  await visitor.page.waitForTimeout(1200);
  check(!(await text.count()), 'opened with a wrong password');
  await field.fill('sendpw');
  await submit.click();
  await text.waitFor();
  check((await text.inputValue()) === 'the secret text', 'wrong text');
  await closeSession(visitor);
});
await step('send a file', async () => {
  await createSend(/file/i, 'File', () => dialog(page).locator('input[type=file]').setInputFiles(file));
  const visitor = await visit('File');
  const text = await content(visitor.page, button(visitor.page, /download/i).first());
  check(text === 'attached-text', text);
  await closeSession(visitor);
});

const exported = path.join(out, `export-${accounts}.json`);
await step('export', async () => {
  await goTo(page, 'tools/export');
  await button(page, /confirm format|export/i)
    .last()
    .click();
  await dialog(page).locator('input[type=password]').fill(password);
  fs.writeFileSync(exported, await content(page, button(dialog(page), /continue/i)));
  check(JSON.parse(fs.readFileSync(exported)).items[0].name === 'Renamed', 'the item is not in the export');
});
await step('import', async () => {
  await goTo(page, 'tools/import');
  await page.locator('ng-select,bit-select').last().click();
  await page.getByRole('option', { name: /bitwarden \(json\)/i }).click();
  await page.locator('input[type=file]').setInputFiles(exported);
  await button(page, /import/i)
    .last()
    .click();
  await poll('the imported item', async () => (await api(user, '/ciphers')).data.length === 2);
  await closeDialogs(page);
});
await finish();
