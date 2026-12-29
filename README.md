
# Notable changes from Vaultwarden Main
* `diesel` (mysql+postgres+sqlite) -> `tokio-postgres` (removed mysql, sqlite)
  * ORMs cause bugs to slip through too often. Postgres (and by extension CockroachDB) are perfect candidates in lieu of others.
* `rocket` -> `axum`
  * Rocket is not production ready. Axum mostly is.
* Env var configuration -> YAML configuration
  * Easier to reason about
* Significantly improved Postgres representation
  * 2FA incomplete system logic now handles concurrent incomplete logins
  * Use indexes where appropriate
  * Using views for authorization
  * Removed the concept of UserOrganization as first class objects (they now are a compound primary key of user and org)

# Bitwarden's v2 encryption
Accounts on Bitwarden's v2 encryption, whose items are stored as one sealed blob each, are supported.

**The web vault in our Docker image (2026.11.5) creates every new account as v2**, there is no setting for
it. Only clients from 2026.10.1 on (2026.10.2 for the desktop app) can open such an account, so update
the apps of new users first. Existing accounts stay as they are and keep working in older clients.

To move them to v2 and to have the other clients register v2 accounts as well, list the client feature flags
in `config.yaml`:

```yaml
client_feature_flags:
  - pm-27278-v2-password-registration # apps create new accounts as v2
  - force-upgrade-v2-encryption # rotating the account's encryption key upgrades it to v2
```

**An account can't go back to v1.** Take a database backup before turning these on.
