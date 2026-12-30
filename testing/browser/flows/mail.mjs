import { button, check, closeSession, enableEmailTwoFactor, fillNewPassword, finish, login, mail, mailCode } from '../lib.mjs';
import { newAccount, newEmail, open, password, step } from '../lib.mjs';
import { createOrganization } from '../organization.mjs';

const user = await newAccount('mail');
await step('turn on two-step login by email', () => enableEmailTwoFactor(user));
await step('log in with a mailed code', async () => {
  const since = Date.now();
  await closeSession(await login(user.email, password, () => mailCode(user.email, since)));
});
const org = await createOrganization(user);
await step('invite someone without an account', async () => {
  const link = await org.invite(newEmail('invited'));
  check(link, 'no link in the invitation');
  const { page } = await open();
  await page.goto(link);
  const start = button(page, /create account|continue/i).or(page.getByRole('link', { name: /create account/i }));
  await page.locator('input[type=password]').or(start).first().waitFor();
  if (!(await page.locator('input[type=password]').count())) await start.first().click();
  await fillNewPassword(page, password);
  await button(page, /create account|join|finish/i)
    .last()
    .click();
  await mail(user.email, /accepted/i);
});
await finish();
