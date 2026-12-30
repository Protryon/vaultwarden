# Test harness

Tests run against a real Postgres from [`../src/test_harness.rs`](../src/test_harness.rs).
There are two layers:

- **Model/query tests** — `run_db_test` gives each test its own throwaway
  database and a direct connection.
- **Endpoint tests** — `TestClient` drives the real axol HTTP server (booted
  once per `cargo test` run against a dedicated `vw_integration` database).
  Colocated with the handlers they cover, in `#[cfg(test)] mod tests` blocks at
  the bottom of the relevant `src/api/**` files.

Both need the Postgres below running.

## 1. Start Postgres

```bash
docker-compose -f testing/docker-compose.yml up -d
# (Docker Compose v2 plugin: `docker compose -f testing/docker-compose.yml up -d`)
```

This runs Postgres on `127.0.0.1:5433` with user/password `vaultwarden`/`vaultwarden`.
Data lives in a tmpfs, so it is fast and wiped when the container stops. These
values are hardcoded to match the constants in [`../src/test_harness.rs`](../src/test_harness.rs).

## 2. Run the tests

```bash
cargo test
```

## 3. Tear down

```bash
docker-compose -f testing/docker-compose.yml down -v
```

## Writing a model/query test

Use `run_db_test`, which creates a fresh migrated database, runs the body, and
**awaits** the database drop afterwards — even if the body panics, so failed
assertions never leak databases:

```rust
use crate::test_harness::run_db_test;
use crate::db::User;

#[tokio::test]
async fn my_test() {
    run_db_test(async |db| {
        let mut user = User::new("a@b.test".to_string());
        user.save(db.conn()).await.unwrap();          // &Conn
        // db.conn_mut() gives &mut Conn for methods that open a transaction
    })
    .await;
}
```

Setup performs the same startup steps as `main.rs`: it installs the global
`CONFIG` (from [`test-config.yaml`](test-config.yaml), embedded into the test
binary), ensures the RSA JWT keys exist, then runs the embedded migrations
against the new database.

## Writing an endpoint test

Use `TestClient`. Each test registers its own random user, so tests are
isolated (the API scopes data per user) and can run in parallel against the one
shared server:

```rust
#[cfg(test)]
mod tests {
    use serde_json::json;
    use crate::test_harness::TestClient;

    #[tokio::test]
    async fn create_folder() {
        let client = TestClient::register_and_login().await;
        let resp = client.post("/api/folders", json!({ "name": "2.enc|mac" })).await;
        resp.assert_ok();
        assert_eq!(resp.json()["object"], "folder");
    }
}
```

The client sends the master password hash as an opaque credential (the server
re-hashes it), so no client-side Bitwarden crypto is needed. `TestClient`
exposes `get`/`post`/`put`/`delete`/`post_form`/`post_multipart` (attachments and
file sends)/`delete_json` (bulk-delete endpoints that take a body on `DELETE`);
responses have `assert_ok`, `assert_status`, and `json` helpers.

Fixtures build common boilerplate and return the created ids/JSON:
`create_folder`, `create_login_cipher`, `create_org`, `create_org_collection`,
`create_org_cipher`, `add_org_member` / `add_org_member_scoped`,
`add_emergency_contact`, and `enable_totp` (plus the `totp_code(secret, step)`
free function for driving TOTP logins). Mail is disabled in the test config, so
org and emergency-access invites to existing users auto-accept and only need
confirming.

## Running against CockroachDB

`VW_TEST_DB_PORT` points the whole suite at another local server. Run it after adding a
migration or non-trivial SQL, since Cockroach is a supported target:

```bash
docker run -d --rm --name vw-crdb -p 127.0.0.1:26257:26257 cockroachdb/cockroach:v23.1.28 start-single-node --insecure
docker exec vw-crdb ./cockroach sql --insecure -e "CREATE USER vaultwarden; GRANT admin TO vaultwarden"
VW_TEST_DB_PORT=26257 cargo test -- --test-threads=1
docker stop vw-crdb
```

Keep `--test-threads=1`: Cockroach aborts conflicting transactions and expects the client to
retry them, which the server does not do, so parallel tests fail with spurious 500s.

## Debugging failures

Endpoint tests only see the HTTP status and body; a `500` comes back with an
empty body. Set `VW_TEST_LOG=1` to log the server side (including the failing
SQL) to stderr:

```bash
VW_TEST_LOG=1 cargo test <name> -- --nocapture
```

Note this crate is edition 2024, so `gen` is a reserved word — don't use it as a
variable name in tests.

## Browser tests

[`browser/`](browser/README.md) runs the real web vault against the server.

## Benchmark

[`bench.mjs`](bench.mjs) measures how long clients wait on a server with 80,000 items. Run it before and after
changing the authorization views, or a query of sync or of the admin console:

```bash
cargo build --release && node testing/bench.mjs
SERVER=path/to/other/build node testing/bench.mjs
```

Times depend on the machine, so compare two builds on the same one. A small account has to stay fast: when it
gets slower with the data of others, a query doesn't use an index.

## CI

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs all of this, clippy, rustfmt and `cargo audit`
on each push to `main` and on pull requests.
