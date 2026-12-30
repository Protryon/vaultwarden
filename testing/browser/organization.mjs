// Steps that several flows need: an organization, its members, account recovery and emergency contacts
import {
  api,
  button,
  check,
  clickIfShown,
  closeDialogs,
  dialog,
  enterCredentials,
  goTo,
  login,
  mail,
  menuItem,
  open,
  closeSession,
  password,
  poll,
  rowMenu,
  settle,
  rowOf,
  skipBreachCheck,
  step,
} from './lib.mjs';

export async function createOrganization(owner) {
  const { page } = owner;
  let id;
  await step('create an organization', async () => {
    await goTo(page, 'create-organization');
    await page.getByLabel(/organization name/i).fill('Org');
    await page.getByLabel(/email/i).first().fill(owner.email);
    await button(page, /submit|create/i)
      .last()
      .click();
    await page.waitForURL(/organizations\/[0-9a-f-]{36}/, { timeout: 20_000 });
    id = page.url().match(/organizations\/([0-9a-f-]{36})/)[1];
  });
  const org = {
    id,
    go: (target) => goTo(page, `organizations/${id}/${target}`),
    api: (target) => api(owner, `/organizations/${id}${target}`),
    items: async () => (await api(owner, `/ciphers/organization-details?organizationId=${id}`)).data,
    member: async (email) => (await org.api('/users')).data.find((member) => member.email === email),
    memberMenu: async (email, entry) => {
      await rowMenu(page, rowOf(page, email), entry);
    },
    addCollection: async (name) => {
      await org.go('vault');
      await button(page, /^(add|new)$/i).click();
      await menuItem(page, /collection|shared folder/i).click();
      await dialog(page).getByLabel(/name/i).first().fill(name);
      await button(dialog(page), /save/i).click();
      await page.getByText(name).first().waitFor();
    },
    /** Returns the link in the invitation */
    invite: async (email) => {
      await org.go('members');
      await button(page, /invite/i)
        .first()
        .click();
      await dialog(page).getByLabel(/email/i).first().fill(email);
      await button(dialog(page), /^save|invite/i)
        .last()
        .click();
      await rowOf(page, email).first().waitFor();
      return (await mail(email, /join/i)).links.find((link) => /accept-organization/.test(link));
    },
  };
  return org;
}

/** Invites an account that is logged in, and confirms it */
export async function addMember(owner, org, member) {
  let link;
  await step('invite a member', async () => {
    link = await org.invite(member.email);
    check(link, 'no link in the invitation');
  });
  await step('accept the invitation', async () => {
    await member.page.goto(link);
    await mail(owner.email, /accepted/i);
  });
  await step('confirm the member', async () => {
    await org.go('members');
    await org.memberMenu(member.email, /confirm/i);
    await button(owner.page, /^confirm/i)
      .last()
      .click();
    await mail(member.email, /confirmed/i);
    check((await org.member(member.email)).status === 2, 'not confirmed');
  });
}

/** Loads the vault again, which locks it, so that it knows of the new organization */
export async function reload(session) {
  const { page } = session;
  await goTo(page, 'vault');
  await page.reload();
  await page.locator('input[type=password]').fill(password);
  await button(page, /unlock/i).click();
  await settle(page);
}

export async function enrollInRecovery(owner, org, member) {
  const { page } = owner;
  await step('turn on the account recovery policy', async () => {
    await org.go('settings/policies');
    await button(page, /account recovery/i)
      .or(page.getByText(/account recovery administration/i))
      .first()
      .click();
    await dialog(page).locator('#enabled-input').check({ force: true });
    await button(dialog(page), /^save/i).click();
    await poll('the policy', async () => (await org.api('/policies')).data.some((policy) => policy.type === 8 && policy.enabled));
  });
  await step('member enrolls in account recovery', async () => {
    await reload(member);
    const member_page = member.page;
    // The web vault hides this when it fails to evaluate the policies
    await member_page.getByRole('link', { name: /^send$/i }).waitFor();
    await button(member_page, /organization menu/i).click();
    await menuItem(member_page, /enroll/i).click();
    await member_page.waitForTimeout(700);
    if (await dialog(member_page).count()) {
      const secret = dialog(member_page).locator('input[type=password]');
      if (await secret.count()) await secret.fill(password);
      await button(dialog(member_page), /log in|enroll|submit|continue|trust/i)
        .last()
        .click();
    }
    await clickIfShown(button(member_page, /^trust$/i));
    await poll('the enrollment', async () => (await org.member(member.email)).resetPasswordEnrolled);
  });
}

/** An admin sets a password for the member, who has to choose another one at the next login */
export async function recoverMember(owner, org, member, newPassword, { resetTwoFactor }) {
  const { page } = owner;
  const temporary = 'recovered-by-admin-55';
  await step('recover the account of the member', async () => {
    const since = Date.now();
    await org.go('members');
    await org.memberMenu(member.email, /recover/i);
    await dialog(page).locator('input[type=password],input[formcontrolname=newPassword]').first().fill(temporary);
    await dialog(page)
      .getByLabel(/confirm new master/i)
      .fill(temporary);
    if (resetTwoFactor)
      await dialog(page)
        .getByLabel(/reset two-step/i)
        .check({ force: true });
    await button(dialog(page), /^save|recover|continue/i)
      .last()
      .click();
    await mail(member.email, /password|recover|reset/i, since);
  });
  await step('member has to choose a new password', async () => {
    const session = await open();
    await enterCredentials(session.page, member.email, temporary);
    const fields = session.page.locator('input[type=password]');
    await fields.nth(1).waitFor();
    const count = await fields.count();
    for (let i = 0; i < count; i++) await fields.nth(i).fill(count === 3 && i === 0 ? temporary : newPassword);
    await skipBreachCheck(session.page);
    const saved = session.page.waitForResponse((r) => r.request().method() !== 'GET' && /\/api\/accounts\/.*password/.test(r.url()));
    await button(session.page, /save|update|change|submit|set/i)
      .last()
      .click();
    check((await saved).ok(), `saving the password: ${(await saved).status()}`);
    await closeSession(session);
    await closeSession(await login(member.email, newPassword));
  });
}

const contacts = async (session) => goTo(session.page, 'settings/emergency-access');
export async function contactMenu(session, other, entry) {
  await contacts(session);
  await rowMenu(session.page, rowOf(session.page, other.email), entry);
}

export async function addEmergencyContact(grantor, contact) {
  const { page } = grantor;
  let link;
  await step('invite an emergency contact', async () => {
    await contacts(grantor);
    await page
      .locator('button')
      .filter({ hasText: /add emergency contact/i })
      .first()
      .click();
    await dialog(page).getByLabel(/email/i).fill(contact.email);
    await button(dialog(page), /^save/i).click();
    link = (await mail(contact.email, /emergency/i)).links.find((l) => /accept-emergency/.test(l));
    check(link, 'no link in the invitation');
  });
  await step('contact accepts', async () => {
    await closeDialogs(contact.page);
    await contact.page.goto(link);
    await mail(grantor.email, /accepted/i);
  });
  await step('confirm the emergency contact', async () => {
    await contactMenu(grantor, contact, /confirm/i);
    await button(dialog(page), /confirm|submit/i)
      .last()
      .click();
    await mail(contact.email, /confirmed/i);
  });
}

export async function getEmergencyAccess(grantor, contact) {
  await step('contact requests access', async () => {
    await contactMenu(contact, grantor, /request access/i);
    await button(contact.page, /request access|yes/i)
      .last()
      .click();
    await mail(grantor.email, /initiated/i);
  });
  await step('approve the request', async () => {
    await contactMenu(grantor, contact, /approve/i);
    await button(grantor.page, /approve/i)
      .last()
      .click();
    await mail(contact.email, /approved/i);
  });
}
