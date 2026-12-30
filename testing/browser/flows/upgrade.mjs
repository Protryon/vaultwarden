// A v1 account that is in an organization and has an emergency contact moves to v2 encryption
import { changePassword, check, checkLogin, checkOpenItem, closeSession, encryptionVersion, finish, login, newAccount } from '../lib.mjs';
import { goTo, password, saveLogin, step } from '../lib.mjs';
import * as organization from '../organization.mjs';

const owner = await newAccount('owner');
let member = await newAccount('member');
const org = await organization.createOrganization(owner);
await organization.addMember(owner, org, member);
await organization.enrollInRecovery(owner, org, member);
await step('member adds a login', async () => {
  await goTo(member.page, 'vault');
  await saveLogin(member.page, 'Legacy');
});
await organization.addEmergencyContact(member, owner);

const upgraded = 'upgraded-to-v2-please';
const recovered = 'my-own-again-88-x';
await step('member upgrades by rotating the key', async () => {
  check((await encryptionVersion(member)) === 1, 'not a v1 account');
  await changePassword(member.page, password, upgraded, true);
  await closeSession(member);
  member = await login(member.email, upgraded);
  check((await encryptionVersion(member)) === 2, 'still a v1 account');
  await checkLogin(member.page, 'Legacy');
});
await organization.recoverMember(owner, org, member, recovered, { resetTwoFactor: false });
await step('member still has the login', async () => {
  await closeSession(member);
  member = await login(member.email, recovered);
  await checkLogin(member.page, 'Legacy');
});
await organization.getEmergencyAccess(member, owner);
await step('contact views the vault', async () => {
  await organization.contactMenu(owner, member, /^view/i);
  await owner.page.getByText('Legacy').first().click();
  await checkOpenItem(owner.page);
});
await finish();
