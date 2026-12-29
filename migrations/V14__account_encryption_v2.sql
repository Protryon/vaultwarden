-- Bitwarden's "v2" account encryption. A v2 account has a signature key pair and a signed
-- security state next to its RSA key pair, and its clients store personal items as one sealed
-- blob. All of it is opaque to the server. The six v2 columns are all set or all null.
ALTER TABLE users
    ADD COLUMN signed_public_key TEXT,
    ADD COLUMN signature_algorithm INT4, -- 0 = ed25519, 1 = mldsa44
    ADD COLUMN signing_key TEXT,
    ADD COLUMN verifying_key TEXT,
    ADD COLUMN security_state TEXT,
    ADD COLUMN security_version INT4,
    -- Id of the current user key, when a client has reported it.
    ADD COLUMN key_id TEXT,
    -- Lets sessions that still hold the v1 user key unwrap the v2 one after an upgrade.
    ADD COLUMN v2_upgrade_token JSONB;

-- Set while reset_password_key still wraps the member's v1 user key.
ALTER TABLE user_organizations ADD COLUMN v2_upgrade_token JSONB;
