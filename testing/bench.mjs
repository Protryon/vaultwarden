// Measures how long clients wait on a server with much data. Run it from the root of the repository:
//   docker-compose -f testing/docker-compose.yml up -d && cargo build --release && node testing/bench.mjs
// It works in a database and a folder of its own. SERVER=path measures another build.
import { execFileSync, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const database = 'vw_bench';
const port = 10950;
const url = `http://127.0.0.1:${port}`;
const container = process.env.DB_CONTAINER || 'vaultwarden-test-postgres';
const psql = (db, input) =>
  execFileSync('docker', ['exec', '-i', container, 'psql', '-qAt', '-v', 'ON_ERROR_STOP=1', '-U', 'vaultwarden', db], { input }).toString();

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vw-bench-'));
let server;
process.on('exit', () => {
  server?.kill();
  fs.rmSync(dir, { recursive: true, force: true });
});
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => process.exit(1));

const serverLog = () => fs.readFileSync(path.join(dir, 'log'), 'utf8').slice(-2000);

async function startServer() {
  psql('postgres', `DROP DATABASE IF EXISTS ${database} WITH (FORCE)`);
  psql('postgres', `CREATE DATABASE ${database}`);
  fs.mkdirSync(path.join(dir, 'data'));
  fs.writeFileSync(
    path.join(dir, 'config.yaml'),
    `api_bind: 127.0.0.1:${port}
db: { host: 127.0.0.1, port: 5433, username: vaultwarden, password: vaultwarden, database: ${database} }
data: ${dir}/data
public: ${url}
web_vault_enabled: false
org_groups_enabled: true
login_ratelimit_max_burst: 1000000
unauthenticated_ratelimit_max_burst: 1000000
password_iterations: 100000
`,
  );
  const log = fs.openSync(path.join(dir, 'log'), 'w');
  const env = { ...process.env, VAULTWARDEN_CONF: path.join(dir, 'config.yaml') };
  server = spawn(process.env.SERVER || 'target/release/vaultwarden', { env, stdio: ['ignore', log, log] });
  for (let i = 0; i < 100; i++) {
    if (
      await fetch(`${url}/alive`).then(
        (r) => r.ok,
        () => false,
      )
    )
      return;
    if (server.exitCode !== null) break;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw Error(`the server does not start:\n${serverLog()}`);
}

async function request(user, method, target, body) {
  const headers = { authorization: `Bearer ${user?.token}`, 'content-type': 'application/json' };
  const response = await fetch(url + target, { method, headers, body: body && JSON.stringify(body) });
  const text = await response.text();
  if (!response.ok) throw Error(`${method} ${target}: ${response.status} ${text.slice(0, 500)}\n${serverLog()}`);
  return text;
}

async function login(user) {
  const form = { grant_type: 'password', username: user.email, password: 'hash', scope: 'api offline_access', client_id: 'web' };
  const device = { device_identifier: user.device, device_name: 'bench', device_type: '14' };
  const response = await fetch(`${url}/identity/connect/token`, { method: 'POST', body: new URLSearchParams({ ...form, ...device }) });
  if (!response.ok) throw Error(`login: ${response.status} ${await response.text()}`);
  user.token = (await response.json()).access_token;
}

async function account(name) {
  const user = { email: `${name}@bench.example`, device: randomUUID() };
  const keys = { encryptedPrivateKey: `2.${'p'.repeat(1600)}|mac`, publicKey: 'k'.repeat(390) };
  const body = { email: user.email, kdf: 0, kdfIterations: 600000, key: '2.key|mac', keys, masterPasswordHash: 'hash', name };
  await request(null, 'POST', '/identity/accounts/register', body);
  await login(user);
  user.id = JSON.parse(await request(user, 'GET', '/api/accounts/profile')).id;
  return user;
}

// An item as the web vault stores it: every field is encrypted, so about 100 to 200 characters
const text = (length) => `2.${'x'.repeat(length)}|mac`;
const loginData = JSON.stringify({
  username: text(90),
  password: text(90),
  totp: null,
  uris: [{ uri: text(110), uriChecksum: text(110), match: null }],
  autofillOnPageLoad: null,
});
const items = (count, columns, values, from = '') => `
  INSERT INTO ciphers (uuid, created_at, updated_at, atype, name, notes, data, ${columns})
  SELECT gen_random_uuid(), now() - i * interval '1 minute', now(), 1, '${text(90)}', '${text(110)}', '${loginData}', ${values}
  FROM generate_series(1, ${count}) i ${from};`;

/** Spreads the items of organizations over their collections, each into one or two of them */
const fillCollections = `
  INSERT INTO collection_ciphers (cipher_uuid, collection_uuid)
  SELECT c.uuid, co.uuid
  FROM (SELECT uuid, organization_uuid, row_number() OVER (PARTITION BY organization_uuid) n FROM ciphers WHERE organization_uuid IS NOT NULL) c
  JOIN (SELECT uuid, organization_uuid, row_number() OVER (PARTITION BY organization_uuid) - 1 n,
               count(*) OVER (PARTITION BY organization_uuid) total FROM collections) co
    ON co.organization_uuid = c.organization_uuid AND (co.n = c.n % co.total OR (c.n % 5 = 0 AND co.n = (c.n / 5 + 1) % co.total))
  ON CONFLICT DO NOTHING;`;

function seed({ large, small, owner, member }, org) {
  psql(
    database,
    `BEGIN;
  -- Others on the same server: 500 people with 100 items each, and 40 organizations
  CREATE TEMP TABLE others AS SELECT gen_random_uuid() id, n FROM generate_series(1, 500) n;
  INSERT INTO users (uuid, created_at, email, name, password_hash, salt, password_iterations, akey, security_stamp, equivalent_domains, excluded_globals)
    SELECT id, now(), 'other-' || n || '@bench.example', 'Other', '', '', 100000, 'key', gen_random_uuid(), '[]', '[]' FROM others;
  INSERT INTO user_revisions (uuid, updated_at) SELECT id, now() FROM others ON CONFLICT DO NOTHING;
  ${items(100, 'user_uuid', 'others.id', 'CROSS JOIN others')}
  CREATE TEMP TABLE orgs AS SELECT gen_random_uuid() id, n FROM generate_series(1, 40) n;
  INSERT INTO organizations (uuid, name, billing_email) SELECT id, 'Other', 'other@bench.example' FROM orgs;
  INSERT INTO user_organizations (user_uuid, organization_uuid, access_all, akey, status, atype)
    SELECT others.id, orgs.id, false, 'key', 2, CASE WHEN others.n <= 40 THEN 0 ELSE 2 END FROM others JOIN orgs ON others.n % 40 = orgs.n % 40;
  INSERT INTO collections (uuid, organization_uuid, name) SELECT gen_random_uuid(), id, '${text(90)}' FROM orgs, generate_series(1, 50);
  INSERT INTO collection_users (user_uuid, collection_uuid)
    SELECT uo.user_uuid, co.uuid FROM user_organizations uo JOIN collections co USING (organization_uuid) WHERE uo.atype = 2 AND uo.akey = 'key';
  ${items(500, 'organization_uuid', 'orgs.id', 'CROSS JOIN orgs')}

  -- An account with 5,000 items in 50 folders, and one with 10 items
  ${items(5000, 'user_uuid', `'${large.id}'`)}
  ${items(10, 'user_uuid', `'${small.id}'`)}
  INSERT INTO folders (uuid, created_at, updated_at, user_uuid, name)
    SELECT gen_random_uuid(), now(), now(), '${large.id}', '${text(90)}' FROM generate_series(1, 50);
  INSERT INTO folder_ciphers (cipher_uuid, folder_uuid)
    SELECT c.uuid, f.uuid FROM (SELECT uuid, row_number() OVER () n FROM ciphers WHERE user_uuid = '${large.id}') c
    JOIN (SELECT uuid, row_number() OVER () - 1 n FROM folders WHERE user_uuid = '${large.id}') f ON c.n % 50 = f.n;
  INSERT INTO favorites (user_uuid, cipher_uuid) SELECT user_uuid, uuid FROM ciphers WHERE user_uuid = '${large.id}' LIMIT 100;
  INSERT INTO attachments (uuid, cipher_uuid, file_name, file_size, akey)
    SELECT gen_random_uuid(), uuid, '${text(90)}', 1000, 'key' FROM (SELECT uuid FROM ciphers ORDER BY uuid LIMIT 5000) c;

  -- An organization with 5,000 items in 200 collections and 100 members in 20 groups
  INSERT INTO collections (uuid, organization_uuid, name) SELECT gen_random_uuid(), '${org}', '${text(90)}' FROM generate_series(1, 199);
  ${items(5000, 'organization_uuid', `'${org}'`)}
  INSERT INTO user_organizations (user_uuid, organization_uuid, access_all, akey, status, atype)
    SELECT id, '${org}'::UUID, false, 'big', 2, 2 FROM others WHERE n <= 98 UNION ALL SELECT '${member.id}', '${org}', false, 'big', 2, 2;
  INSERT INTO groups (uuid, organization_uuid, name, access_all, creation_date, revision_date)
    SELECT gen_random_uuid(), '${org}', 'Group ' || n, false, now(), now() FROM generate_series(1, 20) n;
  CREATE TEMP TABLE numbered AS SELECT uuid, row_number() OVER () n FROM groups WHERE organization_uuid = '${org}';
  INSERT INTO group_users (group_uuid, user_uuid)
    SELECT g.uuid, u.user_uuid FROM (SELECT user_uuid, row_number() OVER () n FROM user_organizations WHERE akey = 'big') u JOIN numbered g ON u.n % 20 = g.n % 20;
  INSERT INTO collection_groups (collection_uuid, group_uuid, read_only, hide_passwords)
    SELECT c.uuid, g.uuid, g.n % 3 = 0, false FROM (SELECT uuid, row_number() OVER () n FROM collections WHERE organization_uuid = '${org}') c
    JOIN numbered g ON c.n % 20 IN (g.n % 20, (g.n + 1) % 20, (g.n + 2) % 20);
  INSERT INTO collection_users (user_uuid, collection_uuid) SELECT '${member.id}', uuid FROM (SELECT uuid FROM collections WHERE organization_uuid = '${org}' LIMIT 50) c
    ON CONFLICT DO NOTHING;
  ${fillCollections}
  COMMIT;
  VACUUM ANALYZE;`,
  );
}

const results = [];
async function measure(name, run) {
  const times = [];
  let size = 0;
  // The first one fills the caches
  await run(0);
  for (const end = Date.now() + 3000; times.length < 5 || (Date.now() < end && times.length < 40); ) {
    const start = performance.now();
    size = (await run(times.length + 1))?.length ?? 0;
    times.push(performance.now() - start);
  }
  times.sort((a, b) => a - b);
  const at = (share) => Math.round(times[Math.ceil(times.length * share) - 1] * 10) / 10;
  results.push({ request: name, 'median ms': at(0.5), 'p95 ms': at(0.95), runs: times.length, KiB: Math.round(size / 1024) });
}

await startServer();
const users = {};
for (const name of ['large', 'small', 'owner', 'member']) users[name] = await account(name);
const { large, small, owner, member } = users;
const orgData = {
  name: 'Big',
  billingEmail: owner.email,
  collectionName: text(90),
  key: '4.key',
  keys: { encryptedPrivateKey: '2.p|mac', publicKey: 'k' },
};
const org = JSON.parse(await request(owner, 'POST', '/api/organizations', orgData)).id;
seed(users, org);

const item = (extra) => ({ type: 1, name: text(90), login: JSON.parse(loginData), favorite: false, ...extra });
const get = (user, target) => () => request(user, 'GET', target);
const oneCollection = psql(database, `SELECT uuid FROM collections WHERE organization_uuid = '${org}' LIMIT 1`).trim();
const orgItem = psql(database, `SELECT uuid FROM ciphers WHERE organization_uuid = '${org}' LIMIT 1`).trim();
const doomed = psql(database, `SELECT uuid FROM ciphers WHERE user_uuid = '${large.id}' ORDER BY uuid LIMIT 100`).trim().split('\n');

await measure('sync, 10 items', get(small, '/api/sync'));
await measure('sync, 5,000 items', get(large, '/api/sync'));
await measure('sync, member (5,000 items in the organization)', get(member, '/api/sync'));
await measure('sync, owner (5,000 items in the organization)', get(owner, '/api/sync'));
await measure('log in', () => login(small));
await measure('add an item', () => request(small, 'POST', '/api/ciphers', item()));
await measure('open an item', get(owner, `/api/ciphers/${orgItem}`));
await measure('change an item of the organization', () => request(owner, 'PUT', `/api/ciphers/${orgItem}`, item({ organizationId: org })));
await measure('delete an item', (i) => request(large, 'DELETE', `/api/ciphers/${doomed[i]}`));
await measure('admin console: items', get(owner, `/api/ciphers/organization-details?organizationId=${org}`));
await measure('admin console: collections', get(owner, `/api/organizations/${org}/collections/details`));
await measure('admin console: members', get(owner, `/api/organizations/${org}/users?includeCollections=true&includeGroups=true`));
await measure('admin console: groups', get(owner, `/api/organizations/${org}/groups/details`));
await measure('admin console: members of a collection', get(owner, `/api/organizations/${org}/collections/${oneCollection}/users`));
console.table(results);
console.log(`load average ${os.loadavg()[0].toFixed(1)} on ${os.cpus().length} cores`);
server.kill();
if (!process.env.KEEP) psql('postgres', `DROP DATABASE ${database} WITH (FORCE)`);
process.exit(0);
