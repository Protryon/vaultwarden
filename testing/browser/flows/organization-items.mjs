import fs from 'node:fs';
import { button, check, clickIfShown, closeDialogs, dialog, finish, newAccount, password, poll, rowMenu, rowOf } from '../lib.mjs';
import { saveLogin, step, url } from '../lib.mjs';
import { createOrganization } from '../organization.mjs';

const owner = await newAccount('owner');
const { page } = owner;
const org = await createOrganization(owner);
const openCollection = async () => {
  await org.go('vault');
  await button(rowOf(page, 'First'), 'First').first().click();
};
const item = () => rowOf(page, 'OrgItem').first();

await step('add collections and an item', async () => {
  await org.addCollection('First');
  await org.addCollection('Second');
  await saveLogin(page, 'OrgItem', async () => {
    await dialog(page).getByRole('combobox').last().click();
    await page.getByRole('option', { name: /First/ }).click();
  });
});
await step('export', async () => {
  await org.go('settings/tools/export');
  await page.getByRole('combobox').last().waitFor();
  await button(page, /^(confirm format|export)/i)
    .last()
    .click();
  await dialog(page).locator('input[type=password]').first().fill(password);
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    button(dialog(page), /continue|export|submit/i)
      .first()
      .click(),
  ]);
  check(/OrgItem/.test(fs.readFileSync(await download.path(), 'utf8')), 'the item is not in the export');
});
await step('import', async () => {
  const before = (await org.api('/collections')).data.length;
  const collection = '11111111-1111-4111-8111-111111111111';
  const date = '2024-01-02T03:04:05.678Z';
  const data = {
    encrypted: false,
    collections: [{ id: collection, organizationId: null, name: 'Imported', externalId: null }],
    items: [
      {
        id: '22222222-2222-4222-8222-222222222222',
        organizationId: '33333333-3333-4333-8333-333333333333',
        folderId: null,
        type: 2,
        reprompt: 0,
        name: 'ImportedNote',
        notes: 'n',
        favorite: false,
        secureNote: { type: 0 },
        collectionIds: [collection],
        creationDate: date,
        revisionDate: date,
      },
    ],
  };
  await org.go('settings/tools/import');
  await page.getByRole('combobox').last().click();
  await page.getByRole('option', { name: /bitwarden \(json\)/i }).click();
  await page.locator('textarea').fill(JSON.stringify(data));
  await button(page, /^import$/i)
    .last()
    .click();
  await clickIfShown(button(page, /^yes$/i));
  await poll('the imported item', async () => (await org.items()).length === 2);
  check((await org.api('/collections')).data.length === before + 1, 'the collection was not imported');
});
await step('add the item to a second collection', async () => {
  await openCollection();
  await rowMenu(page, item(), /assign|collections|shared folders/i);
  await dialog(page).getByRole('combobox').last().click();
  await page
    .getByRole('option', { name: /Second/ })
    .first()
    .click();
  await dialog(page).locator('h1,h2').first().click();
  await button(dialog(page), /assign|save/i)
    .last()
    .click();
  await poll('the item to be in two collections', async () => (await org.items()).some((i) => i.collectionIds.length === 2));
});
await step('trash and restore in bulk', async () => {
  const trashed = (count) =>
    poll(`${count} items in the trash`, async () => (await org.items()).filter((i) => i.deletedDate).length === count);
  await openCollection();
  await item().getByRole('checkbox').check({ force: true });
  await button(page, /^delete$/i)
    .first()
    .click();
  await button(page, /^(delete|yes)$/i)
    .last()
    .click();
  await trashed(1);
  await closeDialogs(page);
  await org.go('vault?type=trash');
  await item().getByRole('checkbox').check({ force: true });
  await button(page, /^restore$/i)
    .first()
    .click();
  await clickIfShown(button(page, /^(yes|restore)$/i).last(), 1500);
  await trashed(0);
});
await step('show the event log', async () => {
  await org.go('reporting/events');
  await page.getByRole('row').nth(3).waitFor();
});
await step('rename the organization', async () => {
  await org.go('settings/account');
  await page.getByLabel(/organization name/i).fill('Renamed');
  await button(page, /^save/i).first().click();
  await poll('the new name', async () => (await org.api('')).name === 'Renamed');
});
await step('delete the organization', async () => {
  await button(page, /delete organization/i).click();
  await dialog(page).locator('input[type=password]').fill(password);
  await button(dialog(page), /delete organization/i).click();
  await poll('the organization to be gone', async () => {
    const response = await page.request.get(`${url}/api/organizations/${org.id}`, { headers: { authorization: owner.token } });
    return response.status() !== 200;
  });
});
await finish();
