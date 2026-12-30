import { button, checkLogin, checkOpenItem, clickIfShown, dialog, fillNewPassword, finish, goTo, login, newAccount } from '../lib.mjs';
import { rowOf, saveLogin, step, url } from '../lib.mjs';
import { addEmergencyContact, contactMenu, getEmergencyAccess } from '../organization.mjs';

const grantor = await newAccount('grantor');
const contact = await newAccount('contact');
await step('add a login', () => saveLogin(grantor.page, 'Legacy'));
await addEmergencyContact(grantor, contact);
await getEmergencyAccess(grantor, contact);
await step('contact views the vault', async () => {
  await contactMenu(contact, grantor, /^view/i);
  await contact.page.getByText('Legacy').first().click();
  await checkOpenItem(contact.page);
});
await step('allow a takeover', async () => {
  const { page } = grantor;
  await goTo(page, 'settings/emergency-access');
  await rowOf(page, contact.email).locator('a,[role=link]').first().click();
  await dialog(page)
    .getByRole('radio', { name: /takeover/i })
    .check({ force: true });
  const saved = page.waitForResponse((r) => r.request().method() === 'PUT' && r.url().startsWith(`${url}/api/emergency-access/`));
  await button(dialog(page), /^save/i).click();
  await saved;
});
const taken = 'taken-over-by-friend-7';
await step('contact takes over the account', async () => {
  const { page } = contact;
  await contactMenu(contact, grantor, /takeover/i);
  await fillNewPassword(dialog(page), taken);
  const saved = page.waitForResponse((r) => r.request().method() === 'POST' && /emergency-access\/[^/]+\/password$/.test(r.url()));
  await button(dialog(page), /^save/i).click();
  await clickIfShown(button(page, /^(yes|continue)$/i).last());
  await saved;
});
await step('log in after the takeover', async () => checkLogin((await login(grantor.email, taken)).page, 'Legacy'));
await finish();
