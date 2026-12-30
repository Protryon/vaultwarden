import { check, fillNewPassword, finish, login, mail, newEmail, open, password, step } from '../lib.mjs';

const email = newEmail('signup');
await step('sign up through the link in the mail', async () => {
  const { page } = await open();
  await page.goto(`${process.env.E2E_URL}/#/signup`);
  await page.getByLabel(/email/i).first().fill(email);
  await page.getByLabel(/^name/i).fill('Tester');
  await page.getByRole('button', { name: /continue/i }).click();
  const { links } = await mail(email, /verify your email/i);
  const link = links.find((link) => link.includes('finish-signup'));
  check(link, 'no link in the mail');
  await page.goto(link);
  await fillNewPassword(page, password);
  await page.getByRole('button', { name: /create account/i }).click();
  await page.waitForURL(({ hash }) => /^#.(vault|setup|login)/.test(hash), { timeout: 20_000 });
});
await step('log in', () => login(email));
await finish();
