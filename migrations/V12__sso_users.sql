-- Bind SSO identities to accounts by the provider's stable (issuer, subject) pair instead of
-- the mutable email claim. An existing account is linked on its first SSO login with a
-- provider-verified email; after that the binding, not the email, selects the account.
CREATE TABLE sso_users (
    user_uuid UUID NOT NULL PRIMARY KEY REFERENCES users(uuid) ON DELETE CASCADE,
    identifier TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
