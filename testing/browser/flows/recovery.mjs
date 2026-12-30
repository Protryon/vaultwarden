import {
  button,
  checkLogin,
  closeDialogs,
  dialog,
  enableEmailTwoFactor,
  finish,
  login,
  newAccount,
  poll,
  saveLogin,
  step,
} from '../lib.mjs';
import { addMember, createOrganization, enrollInRecovery, recoverMember } from '../organization.mjs';

const owner = await newAccount('owner');
const member = await newAccount('member');
const { page } = owner;
await step('member adds a login', () => saveLogin(member.page, 'Login'));
const org = await createOrganization(owner);
await addMember(owner, org, member);
await step('restrict Sends with a policy', async () => {
  await org.go('settings/policies');
  await page
    .locator('button')
    .filter({ hasText: /manage send/i })
    .first()
    .click();
  await dialog(page).locator('#enableSendControlsPolicySwitch-input').waitFor();
  await dialog(page)
    .getByLabel(/always show member/i)
    .check({ force: true });
  // The open tab of the member has to hear of it
  const heard = member.page.waitForResponse(
    async (response) =>
      response.url().includes('/api/sync') && (await response.json()).policies.some((policy) => policy.type === 21 && policy.enabled),
  );
  heard.catch(() => {});
  await button(dialog(page), /^save/i).click();
  await poll('the policy', async () => {
    const policy = await org.api('/policies/21');
    return policy.enabled && policy.data.disableHideEmail;
  });
  await heard;
  await closeDialogs(page);
});
await enrollInRecovery(owner, org, member);
await step('member turns on two-step login', () => enableEmailTwoFactor(member));
await recoverMember(owner, org, member, 'my-own-again-88-x', { resetTwoFactor: true });
await step('member still has the login', async () => checkLogin((await login(member.email, 'my-own-again-88-x')).page, 'Login'));
await finish();
