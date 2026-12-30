// Opens every page. `finish` fails the flow if one of them asks for something the server doesn't have.
import { check, finish, goTo, newAccount, step } from '../lib.mjs';
import { createOrganization } from '../organization.mjs';

const user = await newAccount('pages');
const { page } = user;
const org = await createOrganization(user);
const reports = ['', '/breach-report', '/reused-passwords-report', '/unsecured-websites-report', '/weak-passwords-report'];
const pages = [
  'vault',
  'sends',
  'tools/generator',
  'tools/import',
  'tools/export',
  ...reports.map((report) => `reports${report}`),
  'reports/exposed-passwords-report',
  'reports/inactive-two-factor-report',
  'settings/account',
  'settings/security/password',
  'settings/security/two-factor',
  'settings/security/device-management',
  'settings/security/security-keys',
  'settings/appearance',
  'settings/domain-rules',
  'settings/emergency-access',
  ...[
    'vault',
    'members',
    'groups',
    'reporting/events',
    'reporting/reports',
    'reporting/reports/reused-passwords-report',
    'settings/account',
    'settings/policies',
    'settings/two-factor',
    'settings/tools/import',
    'settings/tools/export',
  ].map((target) => `organizations/${org.id}/${target}`),
];
for (const target of pages)
  await step(target.replace(org.id, ':id'), async () => {
    await goTo(page, target);
    await page.locator('h1').first().waitFor();
    check(page.url().includes(target), `redirected to ${page.url()}`);
  });
await finish();
