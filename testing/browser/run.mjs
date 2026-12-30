// Runs the flows in flows/ against a real server and web vault. See README.md.
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { startMailSink } from './mail-sink.mjs';

const here = import.meta.dirname;
const repo = path.resolve(here, '../..');
const out = path.join(here, 'output');
const image = process.env.IMAGE;
const binary = path.resolve(process.env.SERVER || path.join(repo, 'target/debug/vaultwarden'));
const parallel = Number(process.env.JOBS || Math.max(2, Math.floor(os.cpus().length / 2)));
// Another Postgres than that of testing/docker-compose.yml
const dbServer = { container: process.env.DB_CONTAINER || 'vaultwarden-test-postgres', port: Number(process.env.VW_TEST_DB_PORT || 5433) };
const flowTimeout = 180_000;

// Each server has its own database, and `port` + 1000 serves it with TLS. `flags` has those for v2 encryption turned on, and `verify` wants new users to confirm their address.
const servers = {
  plain: { port: 10898, database: 'vw_web_vault', flags: [] },
  flags: { port: 10897, database: 'vw_web_vault_flags', flags: ['pm-27278-v2-password-registration', 'force-upgrade-v2-encryption'] },
  verify: { port: 10896, database: 'vw_web_vault_verify', flags: [], settings: 'signups_verify: true' },
};
// v1 accounts are registered by the test like an old client does, v2 accounts through the web vault
const both = ['v1', 'v2'].map((accounts) => ({ server: 'plain', accounts }));
const flows = {
  personal: both,
  security: both,
  'security-keys': [{ server: 'plain', accounts: 'v2' }],
  organization: both,
  'organization-items': both,
  recovery: both,
  emergency: both,
  mail: both,
  pages: [{ server: 'plain', accounts: 'v2' }],
  signup: [{ server: 'verify', accounts: 'v2' }],
  upgrade: [{ server: 'flags', accounts: 'v1' }],
};

const publicUrl = ({ port }) => `https://localhost:${port + 1000}`;

/** The web vault refuses to work without https, so put a self-signed certificate in front of the servers */
function startTls() {
  const [key, cert] = ['key.pem', 'cert.pem'].map((name) => path.join(out, name));
  const options = ['-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=localhost', '-keyout', key, '-out', cert];
  execFileSync('openssl', ['req', '-x509', ...options], { stdio: 'ignore' });
  for (const { port } of Object.values(servers)) {
    const proxy = tls.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, (client) => {
      const server = net.connect(port, '127.0.0.1');
      client.on('error', () => server.destroy()).on('close', () => server.destroy());
      server.on('error', () => client.destroy()).on('close', () => client.destroy());
      client.pipe(server).pipe(client);
    });
    // Must not keep the process alive once the flows are done
    proxy.listen(port + 1000, '127.0.0.1').unref();
  }
}

const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const sql = (...statements) =>
  docker('exec', dbServer.container, 'psql', '-q', '-U', 'vaultwarden', 'postgres', ...statements.flatMap((s) => ['-c', s]));

/** The web vault that the Dockerfile ships, or that of WEB_VAULT. */
function webVault() {
  if (process.env.WEB_VAULT) return path.resolve(process.env.WEB_VAULT);
  const [, ref, digest] = fs.readFileSync(path.join(repo, 'Dockerfile'), 'utf8').match(/^FROM (\S+@sha256:(\w+)) as vault/im);
  const dir = path.join(here, 'output', `web-vault-${digest.slice(0, 12)}`);
  if (!fs.existsSync(dir)) {
    console.log(`fetching ${ref}`);
    const container = docker('create', ref, 'none');
    try {
      docker('cp', `${container}:/web-vault`, `${dir}.partial`);
      fs.renameSync(`${dir}.partial`, dir);
    } finally {
      docker('rm', container);
    }
  }
  return dir;
}

async function startServer(name, mailPort, vault) {
  const { port, database, flags, settings = '' } = servers[name];
  const busy = await fetch(`http://localhost:${port}`).then(
    () => true,
    () => false,
  );
  if (busy) throw Error(`port ${port} is in use`);
  sql(`DROP DATABASE IF EXISTS ${database} WITH (FORCE)`, `CREATE DATABASE ${database}`);
  const dir = path.join(out, `server-${name}`);
  fs.rmSync(path.join(dir, 'data'), { recursive: true, force: true });
  fs.mkdirSync(path.join(dir, 'data'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'config.yaml'),
    `api_bind: 127.0.0.1:${port}
db: { host: 127.0.0.1, port: ${dbServer.port}, username: vaultwarden, password: vaultwarden, database: ${database} }
data: ${image ? '/data' : path.join(dir, 'data')}
public: ${publicUrl(servers[name])}
web_vault: ${image ? '/web-vault' : vault}
login_ratelimit_seconds: 1
login_ratelimit_max_burst: 1000000
unauthenticated_ratelimit_max_burst: 1000000
password_iterations: 100000
org_groups_enabled: true
org_events_enabled: true
email_2fa: {}
smtp: { host: 127.0.0.1, port: ${mailPort}, security: off, from_address: vault@test.example, from_name: Vault }
${flags.length ? `client_feature_flags: [${flags.join(', ')}]` : ''}
${settings}
`,
  );
  const log = fs.openSync(path.join(dir, 'server.log'), 'w');
  const options = { cwd: dir, stdio: ['ignore', log, log] };
  const container = `vw-web-vault-${name}`;
  const child = image
    ? spawn(
        'docker',
        [
          'run',
          '--rm',
          '--name',
          container,
          '--network',
          'host',
          '-v',
          `${dir}/config.yaml:/runtime/config.yaml:ro`,
          '-v',
          `${dir}/data:/data`,
          '--user',
          `${process.getuid()}:${process.getgid()}`,
          image,
        ],
        options,
      )
    : spawn(binary, options);
  let exited = false;
  child.on('exit', () => (exited = true));
  child.on('error', (e) => console.error(e.message));
  const stop = () => {
    if (exited) return;
    if (image) docker('rm', '-f', container);
    else child.kill();
  };
  for (let i = 0; i < 100; i++) {
    if (exited) break;
    if ((await fetch(`http://localhost:${port}/api/alive`).catch(() => null))?.ok) return { stop };
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  stop();
  throw Error(`the ${name} server did not start, see ${dir}/server.log`);
}

function runFlow({ flow, server, accounts }) {
  const name = `${flow}-${accounts}`;
  const file = path.join(out, `${name}.log`);
  const log = fs.openSync(file, 'w');
  const started = Date.now();
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(here, 'flows', `${flow}.mjs`)], {
      stdio: ['ignore', log, log],
      timeout: flowTimeout,
      env: {
        ...process.env,
        E2E_URL: publicUrl(servers[server]),
        // For the requests that the tests make themselves
        E2E_PLAIN_URL: `http://localhost:${servers[server].port}`,
        E2E_ACCOUNTS: accounts,
        E2E_OUT: out,
        E2E_NAME: name,
      },
    });
    child.on('exit', (code) => {
      const ok = code === 0;
      console.log(`${ok ? 'ok  ' : 'FAIL'} ${name} (${Math.round((Date.now() - started) / 1000)}s)`);
      if (!ok) console.log(fs.readFileSync(file, 'utf8').replace(/^/gm, '     '));
      resolve(ok);
    });
  });
}

const wanted = process.argv.slice(2);
const unknown = wanted.filter((name) => !flows[name]);
if (unknown.length) throw Error(`unknown flow ${unknown}, choose from ${Object.keys(flows).join(', ')}`);
const queue = Object.entries(flows)
  .filter(([flow]) => !wanted.length || wanted.includes(flow))
  .flatMap(([flow, variants]) => variants.map((variant) => ({ flow, ...variant })));

fs.mkdirSync(out, { recursive: true });
for (const file of fs.readdirSync(out)) if (/\.(log|png|jsonl)$/.test(file)) fs.rmSync(path.join(out, file));
startTls();
const vault = image ? null : webVault();
const mail = await startMailSink(path.join(out, 'mail.jsonl'));
const running = [];
// Also when this process ends early, as the servers would keep running and block the ports
const stopAll = () => running.splice(0).forEach((server) => server.stop());
process.on('exit', stopAll);
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, () => process.exit(1));

let failed = 0;
try {
  for (const name of new Set(queue.map((job) => job.server))) running.push(await startServer(name, mail.port, vault));
  const total = queue.length;
  await Promise.all(
    Array.from({ length: parallel }, async () => {
      for (let job; (job = queue.shift());) if (!(await runFlow(job))) failed++;
    }),
  );
  console.log(`${total - failed} of ${total} flows passed`);
} finally {
  stopAll();
  mail.close();
}
process.exitCode = failed ? 1 : 0;
