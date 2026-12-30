import { button, check, clickIfShown, closeDialogs, dialog, finish, newAccount, poll, rowOf, saveLogin, step } from '../lib.mjs';
import { addMember, createOrganization, reload } from '../organization.mjs';

const owner = await newAccount('owner');
const member = await newAccount('member');
const { page } = owner;
const org = await createOrganization(owner);

await step('add a collection', () => org.addCollection('Shared'));
await step('add an item to it', async () => {
  await saveLogin(page, 'OrgItem', async () => {
    await dialog(page).getByRole('combobox').last().click();
    await clickIfShown(page.getByRole('option', { name: /Shared/ }));
  });
  await button(page, 'Shared').first().click();
  await page.getByText('OrgItem').first().waitFor();
});
await addMember(owner, org, member);
await step('give the member access through a group', async () => {
  await org.go('groups');
  await page
    .locator('button')
    .filter({ hasText: /add group/i })
    .first()
    .click();
  await dialog(page).getByLabel(/name/i).first().fill('Group');
  for (const [tab, option] of [
    [/members/i, member.email],
    [/collections/i, 'Shared'],
  ]) {
    await dialog(page).getByRole('tab', { name: tab }).click();
    await dialog(page).getByRole('combobox').last().click();
    await page.getByRole('option').filter({ hasText: option }).first().click();
    await dialog(page).locator('h1,h2').first().click();
  }
  await button(dialog(page), /^save/i).click();
  await rowOf(page, 'Group').first().waitFor();
});
await step('member sees the item', async () => {
  await reload(member);
  await member.page.getByText('OrgItem').first().waitFor();
});
await step('edit the member', async () => {
  await org.go('members');
  await rowOf(page, member.email)
    .getByRole('button', { name: /^Tester$|^T$/ })
    .or(rowOf(page, member.email).getByText(member.email))
    .first()
    .click();
  const saved = page.waitForResponse((r) => r.request().method() === 'PUT' && /\/users\//.test(r.url()));
  await button(dialog(page), /^save/i).click();
  check((await saved).ok(), `saving the member: ${(await saved).status()}`);
});
await step('revoke and restore the member', async () => {
  const status = (wanted) => poll(`status ${wanted}`, async () => (await org.member(member.email)).status === wanted);
  await org.go('members');
  await org.memberMenu(member.email, /revoke/i);
  await button(page, /revoke/i)
    .last()
    .click();
  await status(-1);
  await closeDialogs(page);
  await page.getByText('Revoked', { exact: true }).first().click();
  await org.memberMenu(member.email, /restore/i);
  await status(2);
});
await finish();
