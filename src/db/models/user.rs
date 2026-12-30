use axol::{Error, ErrorExt, Result};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde::Serialize;
use serde_json::Value;
use serde_json::json;
use tokio_postgres::Row;

use crate::CONFIG;
use crate::api::PasswordData;
use crate::crypto;
use crate::db::Conn;
use crate::db::TwoFactor;
use crate::util::format_date;
use uuid::Uuid;

use super::Invitation;
use super::UserOrgStatus;
use super::UserOrgType;
use super::UserOrganization;
use super::{DeletedFiles, Device};

#[derive(Debug)]
pub struct User {
    pub uuid: Uuid,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub verified_at: Option<DateTime<Utc>>,
    pub last_verifying_at: Option<DateTime<Utc>>,
    pub login_verify_count: i32,

    pub email: String,
    pub email_new: Option<String>,
    pub email_new_token: Option<String>,
    pub name: String,

    pub password_hash: Vec<u8>,
    pub salt: Vec<u8>,
    pub password_iterations: i32,
    pub password_hint: Option<String>,

    pub akey: String,
    pub private_key: Option<String>,
    pub public_key: Option<String>,

    pub totp_secret: Option<String>, // todo: do we need to hide this somewhere?
    pub totp_recover: Option<String>,

    pub security_stamp: Uuid,
    pub stamp_exception: Option<String>,

    pub equivalent_domains: String,
    pub excluded_globals: String,

    pub client_kdf_type: i32,
    pub client_kdf_iter: i32,
    pub client_kdf_memory: Option<i32>,
    pub client_kdf_parallelism: Option<i32>,

    pub api_key: Option<String>,

    pub avatar_color: Option<String>,

    pub external_id: Option<String>,

    pub force_password_reset: bool,

    /// Set for accounts on Bitwarden's v2 encryption.
    pub v2_keys: Option<AccountKeysV2>,
    pub key_id: Option<KeyId>,
    /// `{"wrappedUserKey1", "wrappedUserKey2"}`, for sessions that still hold the v1 user key.
    pub v2_upgrade_token: Option<Value>,

    /// What the row had when it was read, see [`User::save`]. `None` for a user that isn't stored yet.
    stored: Option<StoredCredentials>,
}

/// The fields that must never go back to an earlier value.
#[derive(Debug)]
struct StoredCredentials {
    password_hash: Vec<u8>,
    akey: String,
    security_stamp: Uuid,
}

/// What a v2 account has on top of the RSA key pair every account has. The signing key is wrapped
/// by the user key; the rest is public. All of it is opaque to the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountKeysV2 {
    pub signed_public_key: String,
    pub signature_algorithm: i32,
    pub signing_key: String,
    pub verifying_key: String,
    pub security_state: String,
    pub security_version: i32,
}

impl AccountKeysV2 {
    fn from_row(row: &Row) -> Option<Self> {
        Some(Self {
            signed_public_key: row.get::<_, Option<String>>("signed_public_key")?,
            signature_algorithm: row.get::<_, Option<i32>>("signature_algorithm")?,
            signing_key: row.get::<_, Option<String>>("signing_key")?,
            verifying_key: row.get::<_, Option<String>>("verifying_key")?,
            security_state: row.get::<_, Option<String>>("security_state")?,
            security_version: row.get::<_, Option<i32>>("security_version")?,
        })
    }
}

/// Id of a user key: 32 lowercase hex characters. Ids are compared as strings, so any other
/// spelling is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyId(pub(super) String);

impl<'de> Deserialize<'de> for KeyId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        if raw.len() != 32 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(serde::de::Error::custom("Key id must be 32 lowercase hex characters"));
        }
        Ok(Self(raw))
    }
}

impl From<Row> for User {
    fn from(row: Row) -> Self {
        Self {
            uuid: row.get(0),
            created_at: row.get(1),
            email: row.get(2),
            name: row.get(3),
            password_hash: row.get(4),
            salt: row.get(5),
            password_iterations: row.get(6),
            password_hint: row.get(7),
            akey: row.get(8),
            private_key: row.get(9),
            public_key: row.get(10),
            totp_secret: row.get(11),
            totp_recover: row.get(12),
            security_stamp: row.get(13),
            equivalent_domains: row.get(14),
            excluded_globals: row.get(15),
            client_kdf_type: row.get(16),
            client_kdf_iter: row.get(17),
            verified_at: row.get(18),
            last_verifying_at: row.get(19),
            login_verify_count: row.get(20),
            email_new: row.get(21),
            email_new_token: row.get(22),
            enabled: row.get(23),
            stamp_exception: row.get(24),
            api_key: row.get(25),
            avatar_color: row.get(26),
            client_kdf_memory: row.get(27),
            client_kdf_parallelism: row.get(28),
            external_id: row.get(29),
            force_password_reset: row.get(30),
            v2_keys: AccountKeysV2::from_row(&row),
            key_id: row.get::<_, Option<String>>("key_id").map(KeyId),
            v2_upgrade_token: row.get("v2_upgrade_token"),
            stored: Some(StoredCredentials {
                password_hash: row.get(4),
                akey: row.get(8),
                security_stamp: row.get(13),
            }),
        }
    }
}

#[derive(Clone, Copy, strum::FromRepr)]
#[repr(i32)]
pub enum UserKdfType {
    Pbkdf2 = 0,
    Argon2id = 1,
}

#[derive(Clone, Copy, strum::FromRepr)]
#[repr(i32)]
enum UserStatus {
    Enabled = 0,
    Invited = 1,
    _Disabled = 2,
}

#[derive(Serialize, Deserialize)]
pub struct UserStampException {
    pub routes: Vec<String>,
    pub security_stamp: Uuid,
    pub expire: i64,
}

impl User {
    pub const CLIENT_KDF_TYPE_DEFAULT: i32 = UserKdfType::Pbkdf2 as i32;
    pub const CLIENT_KDF_ITER_DEFAULT: i32 = 600_000;

    pub fn new(email: String) -> Self {
        let now = Utc::now();
        let email = email.to_lowercase();

        Self {
            uuid: Uuid::new_v4(),
            enabled: true,
            created_at: now,
            verified_at: None,
            last_verifying_at: None,
            login_verify_count: 0,
            name: email.clone(),
            email,
            akey: String::new(),
            email_new: None,
            email_new_token: None,
            password_hash: Vec::new(),
            salt: crypto::get_random_bytes::<64>().to_vec(),
            password_iterations: CONFIG.settings.password_iterations,
            security_stamp: Uuid::new_v4(),
            stamp_exception: None,
            password_hint: None,
            private_key: None,
            public_key: None,
            totp_secret: None,
            totp_recover: None,
            equivalent_domains: "[]".to_string(),
            excluded_globals: "[]".to_string(),
            client_kdf_type: Self::CLIENT_KDF_TYPE_DEFAULT,
            client_kdf_iter: Self::CLIENT_KDF_ITER_DEFAULT,
            client_kdf_memory: None,
            client_kdf_parallelism: None,
            api_key: None,
            avatar_color: None,
            external_id: None,
            force_password_reset: false,
            v2_keys: None,
            key_id: None,
            v2_upgrade_token: None,
            stored: None,
        }
    }

    pub fn check_valid_password(&self, password: &str) -> bool {
        crypto::verify_password_hash(password.as_bytes(), &self.salt, &self.password_hash, self.password_iterations as u32)
    }

    pub fn check_valid_password_data(&self, data: &PasswordData) -> Result<()> {
        match &data.master_password_hash {
            Some(mph) => {
                if !self.check_valid_password(mph) {
                    err!("Invalid password");
                }
            }
            None => {
                err!("No validation");
            }
        }

        Ok(())
    }

    pub fn check_valid_recovery_code(&self, recovery_code: &str) -> bool {
        if let Some(ref totp_recover) = self.totp_recover {
            // Clients show the code in groups of four, so spaces and case don't matter
            crate::crypto::ct_eq(recovery_code.replace(' ', "").to_lowercase(), totp_recover.to_lowercase())
        } else {
            false
        }
    }

    pub fn check_valid_api_key(&self, key: &str) -> bool {
        matches!(self.api_key, Some(ref api_key) if crate::crypto::ct_eq(api_key, key))
    }

    pub fn set_external_id(&mut self, external_id: Option<String>) {
        //Check if external id is empty. We don't want to have
        //empty strings in the database
        let mut ext_id: Option<String> = None;
        if let Some(external_id) = external_id
            && !external_id.is_empty()
        {
            ext_id = Some(external_id);
        }
        self.external_id = ext_id;
    }

    /// Set the password hash generated
    /// And resets the security_stamp. Based upon the allow_next_route the security_stamp will be different.
    ///
    /// # Arguments
    ///
    /// * `password` - A str which contains a hashed version of the users master password.
    /// * `new_key` - A String  which contains the new aKey value of the users master password.
    /// * `allow_next_route` - A Option<Vec<String>> with the function names of the next allowed (rocket) routes.
    ///   These routes are able to use the previous stamp id for the next 2 minutes.
    ///   After these 2 minutes this stamp will expire.
    ///
    pub async fn set_password(
        &mut self,
        password: &str,
        new_key: Option<String>,
        reset_security_stamp: bool,
        allow_next_route: Option<Vec<String>>,
        conn: &Conn,
    ) -> Result<()> {
        self.password_hash = crypto::hash_password(password.as_bytes(), &self.salt, self.password_iterations as u32);

        if let Some(route) = allow_next_route {
            self.set_stamp_exception(route);
        }

        if let Some(new_key) = new_key {
            self.akey = new_key;
        }

        if reset_security_stamp {
            self.reset_security_stamp(conn).await?;
        }
        Ok(())
    }

    pub async fn reset_security_stamp(&mut self, conn: &Conn) -> Result<()> {
        self.security_stamp = Uuid::new_v4();
        // Invalidate all existing refresh-tokens so they can no longer be used.
        Device::rotate_refresh_tokens_by_user(conn, self.uuid).await?;
        Ok(())
    }

    /// Set the stamp_exception to only allow a subsequent request matching a specific route using the current security-stamp.
    ///
    /// # Arguments
    /// * `route_exception` - A Vec<String> with the function names of the next allowed (rocket) routes.
    ///   These routes are able to use the previous stamp id for the next 2 minutes.
    ///   After these 2 minutes this stamp will expire.
    ///
    pub fn set_stamp_exception(&mut self, route_exception: Vec<String>) {
        let stamp_exception = UserStampException {
            routes: route_exception,
            security_stamp: self.security_stamp,
            expire: (Utc::now() + Duration::minutes(2)).timestamp(),
        };
        self.stamp_exception = Some(serde_json::to_string(&stamp_exception).unwrap_or_default());
    }

    /// Resets the stamp_exception to prevent re-use of the previous security-stamp
    pub fn reset_stamp_exception(&mut self) {
        self.stamp_exception = None;
    }
}

impl User {
    pub async fn last_revision(&self, conn: &Conn) -> Result<DateTime<Utc>> {
        Ok(conn.query_one(r"SELECT coalesce(updated_at, now()) FROM user_revisions WHERE uuid = $1", &[&self.uuid]).await.ise()?.get(0))
    }

    /// Clients only sync when this date is newer than their last sync.
    pub async fn flag_revision_for(conn: &Conn, uuid: Uuid) -> Result<()> {
        conn.execute(
            r"INSERT INTO user_revisions (uuid, updated_at) VALUES ($1, now()) ON CONFLICT (uuid) DO UPDATE SET updated_at = EXCLUDED.updated_at",
            &[&uuid],
        )
        .await
        .ise()?;
        Ok(())
    }

    pub async fn flag_revision(&self, conn: &Conn) -> Result<()> {
        Self::flag_revision_for(conn, self.uuid).await
    }

    /// The account's asymmetric key pair in Bitwarden's `PrivateKeysResponseModel` shape
    /// (`object: "privateKeys"`). Shared by the profile, the `/accounts/keys` response and the
    /// `/connect/token` auth response so they can't drift.
    ///
    /// Null for an account without keys yet: the clients' models require them once it's an object.
    pub fn account_keys_json(&self) -> Value {
        if self.private_key.is_none() {
            return Value::Null;
        }
        let v2 = self.v2_keys.as_ref();
        json!({
            "publicKeyEncryptionKeyPair": {
                "wrappedPrivateKey": self.private_key,
                "publicKey": self.public_key,
                "signedPublicKey": v2.map(|k| &k.signed_public_key),
                "object": "publicKeyEncryptionKeyPair"
            },
            "signatureKeyPair": v2.map(|k| json!({
                "wrappedSigningKey": k.signing_key,
                "verifyingKey": k.verifying_key,
                "object": "signatureKeyPair",
            })),
            "securityState": v2.map(|k| json!({
                "securityState": k.security_state,
                "securityVersion": k.security_version,
            })),
            "object": "privateKeys"
        })
    }

    /// The keys any other user may see, in Bitwarden's `PublicKeysResponseModel` shape.
    pub fn public_keys_json(&self) -> Value {
        let v2 = self.v2_keys.as_ref();
        json!({
            "publicKey": self.public_key,
            "signedPublicKey": v2.map(|k| &k.signed_public_key),
            "verifyingKey": v2.map(|k| &k.verifying_key),
            "object": "publicKeys"
        })
    }

    pub async fn to_json(&self, conn: &Conn) -> Result<Value> {
        let mut orgs_json = Vec::new();
        for c in UserOrganization::find_by_user_with_status(conn, self.uuid, UserOrgStatus::Confirmed).await.ise()? {
            orgs_json.push(c.to_json(conn).await.ise()?);
        }

        // `organizationsNew` additionally includes Accepted-but-not-yet-Confirmed memberships;
        // newer clients prefer it and fall back to `organizations`.
        let mut orgs_new_json = orgs_json.clone();
        for c in UserOrganization::find_by_user_with_status(conn, self.uuid, UserOrgStatus::Accepted).await.ise()? {
            orgs_new_json.push(c.to_json(conn).await.ise()?);
        }

        let twofactor_enabled = !TwoFactor::find_by_user_official(conn, self.uuid).await.ise()?.is_empty();

        // TODO: Might want to save the status field in the DB
        let status = if self.password_hash.is_empty() {
            UserStatus::Invited
        } else {
            UserStatus::Enabled
        };

        Ok(json!({
            "_status": status as i32,
            "id": self.uuid,
            "name": self.name,
            "email": self.email,
            "emailVerified": !CONFIG.mail_enabled() || self.verified_at.is_some(),
            "premium": true,
            "premiumFromOrganization": false,
            "masterPasswordHint": self.password_hint,
            "culture": "en-US",
            "twoFactorEnabled": twofactor_enabled,
            "key": self.akey,
            "privateKey": self.private_key,
            "accountKeys": self.account_keys_json(),
            "securityStamp": self.security_stamp,
            "organizations": orgs_json,
            "organizationsNew": orgs_new_json,
            "providers": [],
            "providerOrganizations": [],
            "forcePasswordReset": self.force_password_reset,
            "verifyDevices": false,
            "avatarColor": self.avatar_color,
            "usesKeyConnector": false,
            "creationDate": format_date(&self.created_at),
            "object": "profile",
        }))
    }

    /// Writes the whole row, but only if the password, the user key and the security stamp are still
    /// the ones that were read. Otherwise a request that overlaps with a password change or a key
    /// rotation would put the old key back, and nothing could be decrypted anymore.
    pub async fn save(&mut self, conn: &Conn) -> Result<()> {
        if self.email.trim().is_empty() {
            return Err(Error::bad_request("User email can't be empty"));
        }

        let stored = self.stored.as_ref();
        let updated = conn.execute(r"INSERT INTO users (uuid, enabled, created_at, verified_at, last_verifying_at, login_verify_count, name, email, akey, email_new, email_new_token, password_hash, salt, password_iterations, security_stamp, stamp_exception, password_hint, private_key, public_key, totp_secret, totp_recover, equivalent_domains, excluded_globals, client_kdf_type, client_kdf_iter, client_kdf_memory, client_kdf_parallelism, api_key, avatar_color, external_id, force_password_reset, signed_public_key, signature_algorithm, signing_key, verifying_key, security_state, security_version, key_id, v2_upgrade_token) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34, $35, $36, $37, $38, $39) ON CONFLICT (uuid) DO UPDATE
        SET
        enabled = EXCLUDED.enabled,
        created_at = EXCLUDED.created_at,
        verified_at = EXCLUDED.verified_at,
        last_verifying_at = EXCLUDED.last_verifying_at,
        login_verify_count = EXCLUDED.login_verify_count,
        name = EXCLUDED.name,
        email = EXCLUDED.email,
        akey = EXCLUDED.akey,
        email_new = EXCLUDED.email_new,
        email_new_token = EXCLUDED.email_new_token,
        password_hash = EXCLUDED.password_hash,
        salt = EXCLUDED.salt,
        password_iterations = EXCLUDED.password_iterations,
        security_stamp = EXCLUDED.security_stamp,
        stamp_exception = EXCLUDED.stamp_exception,
        password_hint = EXCLUDED.password_hint,
        private_key = EXCLUDED.private_key,
        public_key = EXCLUDED.public_key,
        totp_secret = EXCLUDED.totp_secret,
        totp_recover = EXCLUDED.totp_recover,
        equivalent_domains = EXCLUDED.equivalent_domains,
        excluded_globals = EXCLUDED.excluded_globals,
        client_kdf_type = EXCLUDED.client_kdf_type,
        client_kdf_iter = EXCLUDED.client_kdf_iter,
        client_kdf_memory = EXCLUDED.client_kdf_memory,
        client_kdf_parallelism = EXCLUDED.client_kdf_parallelism,
        api_key = EXCLUDED.api_key,
        avatar_color = EXCLUDED.avatar_color,
        external_id = EXCLUDED.external_id,
        force_password_reset = EXCLUDED.force_password_reset,
        signed_public_key = EXCLUDED.signed_public_key,
        signature_algorithm = EXCLUDED.signature_algorithm,
        signing_key = EXCLUDED.signing_key,
        verifying_key = EXCLUDED.verifying_key,
        security_state = EXCLUDED.security_state,
        security_version = EXCLUDED.security_version,
        key_id = EXCLUDED.key_id,
        v2_upgrade_token = EXCLUDED.v2_upgrade_token
        WHERE users.password_hash = $40 AND users.akey = $41 AND users.security_stamp = $42", &[
            &self.uuid,
            &self.enabled,
            &self.created_at,
            &self.verified_at,
            &self.last_verifying_at,
            &self.login_verify_count,
            &self.name,
            &self.email,
            &self.akey,
            &self.email_new,
            &self.email_new_token,
            &self.password_hash,
            &self.salt,
            &self.password_iterations,
            &self.security_stamp,
            &self.stamp_exception,
            &self.password_hint,
            &self.private_key,
            &self.public_key,
            &self.totp_secret,
            &self.totp_recover,
            &self.equivalent_domains,
            &self.excluded_globals,
            &self.client_kdf_type,
            &self.client_kdf_iter,
            &self.client_kdf_memory,
            &self.client_kdf_parallelism,
            &self.api_key,
            &self.avatar_color,
            &self.external_id,
            &self.force_password_reset,
            &self.v2_keys.as_ref().map(|k| &k.signed_public_key),
            &self.v2_keys.as_ref().map(|k| k.signature_algorithm),
            &self.v2_keys.as_ref().map(|k| &k.signing_key),
            &self.v2_keys.as_ref().map(|k| &k.verifying_key),
            &self.v2_keys.as_ref().map(|k| &k.security_state),
            &self.v2_keys.as_ref().map(|k| k.security_version),
            &self.key_id.as_ref().map(|k| &k.0),
            &self.v2_upgrade_token,
            &stored.map(|s| &s.password_hash),
            &stored.map(|s| &s.akey),
            &stored.map(|s| s.security_stamp),
        ]).await.ise()?;
        if updated == 0 {
            err_code!("The account was changed at the same time. Please try again.", axol::http::StatusCode::Conflict)
        }
        self.stored = Some(StoredCredentials {
            password_hash: self.password_hash.clone(),
            akey: self.akey.clone(),
            security_stamp: self.security_stamp,
        });
        self.flag_revision(conn).await.ise()?;
        Ok(())
    }

    pub async fn delete(&self, conn: &Conn) -> Result<DeletedFiles> {
        for user_org in UserOrganization::find_by_user_with_status(conn, self.uuid, UserOrgStatus::Confirmed).await.ise()? {
            if user_org.atype == UserOrgType::Owner
                && UserOrganization::count_confirmed_by_org_and_type(conn, user_org.organization_uuid, UserOrgType::Owner).await.ise()? <= 1
            {
                err!("Can't delete last owner")
            }
        }
        Invitation::take(conn, &self.email).await.ise()?; // Delete invitation if any
        let ciphers = conn.query(r"SELECT uuid FROM ciphers WHERE user_uuid = $1", &[&self.uuid]).await.ise()?;
        let sends = conn.query(r"SELECT uuid FROM sends WHERE user_uuid = $1", &[&self.uuid]).await.ise()?;
        conn.execute(r"DELETE FROM users WHERE uuid = $1", &[&self.uuid]).await.ise()?;
        Ok(DeletedFiles::of_ciphers(ciphers.into_iter().map(|row| row.get(0))).and(DeletedFiles::of_sends(sends.into_iter().map(|row| row.get(0)))))
    }

    pub async fn get(conn: &Conn, uuid: Uuid) -> Result<Option<Self>> {
        Ok(conn.query_opt(r"SELECT * FROM users WHERE uuid = $1", &[&uuid]).await.ise()?.map(Into::into))
    }

    pub async fn find_by_organization(conn: &Conn, organization_uuid: Uuid) -> Result<Vec<Self>> {
        let sql = r"SELECT u.* FROM users u INNER JOIN user_organizations uo ON uo.user_uuid = u.uuid WHERE uo.organization_uuid = $1";
        Ok(conn.query(sql, &[&organization_uuid]).await.ise()?.into_iter().map(|x| x.into()).collect())
    }

    /// Addresses are stored in lower case. The one as given is for accounts from before that was so.
    pub async fn find_by_email(conn: &Conn, email: &str) -> Result<Option<Self>> {
        let sql = r"SELECT * FROM users WHERE email = $1 OR email = $2 ORDER BY email = $1 DESC LIMIT 1";
        Ok(conn.query_opt(sql, &[&email.to_lowercase(), &email]).await.ise()?.map(Into::into))
    }

    pub async fn find_by_external_id(conn: &Conn, id: &str) -> Result<Option<Self>> {
        Ok(conn.query_opt(r"SELECT * FROM users WHERE external_id = $1", &[&id]).await.ise()?.map(Into::into))
    }

    pub async fn get_all(conn: &Conn) -> Result<Vec<Self>> {
        Ok(conn.query(r"SELECT * FROM users", &[]).await.ise()?.into_iter().map(|x| x.into()).collect())
    }

    pub async fn last_active(&self, conn: &Conn) -> Result<Option<DateTime<Utc>>> {
        Ok(Device::find_latest_active_by_user(conn, self.uuid).await.ise()?.map(|x| x.updated_at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_harness::run_db_test;

    #[tokio::test]
    async fn force_password_reset_flag_round_trips() {
        // A11: the force-password-reset flag must persist and be reflected in the profile.
        run_db_test(async |db| {
            let mut user = User::new("force-reset@example.test".to_string());
            assert!(!user.force_password_reset, "new users default to not-forced");
            user.save(db.conn()).await.unwrap();

            // An admin reset sets it; it survives a reload and shows in the profile.
            user.force_password_reset = true;
            user.save(db.conn()).await.unwrap();
            let reloaded = User::get(db.conn(), user.uuid).await.unwrap().expect("user exists");
            assert!(reloaded.force_password_reset);
            assert_eq!(reloaded.to_json(db.conn()).await.unwrap()["forcePasswordReset"], true);

            // Changing the password clears it again.
            user.force_password_reset = false;
            user.save(db.conn()).await.unwrap();
            let reloaded = User::get(db.conn(), user.uuid).await.unwrap().expect("user exists");
            assert!(!reloaded.force_password_reset);
        })
        .await;
    }

    /// A slow request must not put the key of before a rotation back.
    #[tokio::test]
    async fn stale_save_does_not_undo_a_new_key() {
        run_db_test(async |db| {
            let mut user = User::new("stale@example.test".to_string());
            user.akey = "old".into();
            user.save(db.conn()).await.unwrap();
            let load = async || User::get(db.conn(), user.uuid).await.unwrap().unwrap();

            let mut stale = load().await;
            let mut current = load().await;
            current.set_password("new", Some("new".into()), true, None, db.conn()).await.unwrap();
            current.save(db.conn()).await.unwrap();

            stale.name = "Renamed".into();
            assert!(stale.save(db.conn()).await.is_err());
            let stored = load().await;
            assert_eq!(stored.akey, "new");
            assert!(stored.check_valid_password("new"));

            // The one that made the change can go on
            current.name = "Renamed".into();
            current.save(db.conn()).await.unwrap();
            assert_eq!(load().await.name, "Renamed");
        })
        .await;
    }
}
