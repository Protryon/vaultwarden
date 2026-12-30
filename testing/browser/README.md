# Browser tests

These use the real web vault in a real browser against a real server. The harness tests in
`src/` treat keys and encrypted data as opaque strings, so only these notice when the web vault
sends something the server doesn't accept, or can't make sense of an answer.

```bash
docker-compose -f testing/docker-compose.yml up -d
cargo build
cd testing/browser
npm ci
npx playwright install --with-deps chromium   # the first time only
npm test                                       # everything
npm test personal recovery                     # some of the flows
IMAGE=vaultwarden-local:test npm test          # a Docker image, with the web vault in it
```

Each file in `flows/` is one flow. Most run twice, with an account on v1 encryption and with one on
v2 (see `flows` in [`run.mjs`](run.mjs)). A flow stops at its first failed step and then shows what
the page looked like. It also fails if the server answered with a 5xx, or with a 404 that isn't
listed in `expected404` in [`lib.mjs`](lib.mjs), even if the web vault hid that.

`output/` holds the log and the screenshots of each flow, the mails and the logs of the servers.

| Variable          | Default                       |                                     |
| ----------------- | ----------------------------- | ----------------------------------- |
| `SERVER`          | `target/debug/vaultwarden`    | the binary to test                  |
| `IMAGE`           |                               | a Docker image to test instead      |
| `WEB_VAULT`       | the one that `Dockerfile` has | folder with a web vault             |
| `JOBS`            | half of the cores             | how many flows run at the same time |
| `VW_TEST_DB_PORT` | `5433`                        | port of the Postgres server         |
| `DB_CONTAINER`    | `vaultwarden-test-postgres`   | its container                       |

The runner creates the databases `vw_web_vault` and `vw_web_vault_flags` anew each time, and uses the
ports 10897, 10898, 11897 and 11898.
