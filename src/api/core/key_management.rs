//! Account keys: Bitwarden's v2 account encryption and user key rotation.
//!
//! A v2 account has a signature key pair and a signed security state on top of its RSA key pair,
//! and its clients store personal items as sealed blobs. Existing (v1) accounts become v2 through a
//! key rotation. The server can't read any of the keys, so what it can do is refuse a request that
//! would leave the account, or some of its items, impossible to decrypt.
//!
//! Upstream: `src/Core/KeyManagement` and `src/Api/KeyManagement`. The checks follow
//! dani-garcia/vaultwarden's port.

use std::collections::HashMap;

use axol::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{accounts::UpdateFolderData, ciphers::CipherData};
use crate::{
    api::{LogOutReason, ws_users},
    auth::Headers,
    db::{AccountKeysV2, Cipher, DB, EmergencyAccess, Folder, KeyId, Organization, Send, User, UserOrganization},
    util::AutoTxn,
};

pub fn route(router: Router) -> Router {
    router
        .get("/users/:uuid/keys", get_user_keys)
        .get("/accounts/key-management/key-rotation-data", get_key_rotation_data)
        .post("/accounts/key-management/rotate-user-account-keys", post_rotate_account_keys)
        .post("/accounts/key-management/rotate-user-keys", post_rotate_user_keys)
        .post("/accounts/key-management/user-key-id", post_user_key_id)
}

/// The `accountKeys` clients send: a v1 key pair, or a v2 one with its signature keys.
// Upstream: AccountKeysRequestModel.cs
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AccountKeysData {
    // Superseded by `public_key_encryption_key_pair`; older clients send only these.
    user_key_encrypted_account_private_key: Option<String>,
    account_public_key: Option<String>,

    public_key_encryption_key_pair: Option<PublicKeyEncryptionKeyPairData>,
    signature_key_pair: Option<SignatureKeyPairData>,
    security_state: Option<SecurityStateData>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct PublicKeyEncryptionKeyPairData {
    wrapped_private_key: String,
    public_key: String,
    signed_public_key: Option<String>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct SignatureKeyPairData {
    signature_algorithm: String,
    wrapped_signing_key: String,
    verifying_key: String,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct SecurityStateData {
    security_state: String,
    security_version: i32,
}

/// Account keys that are complete enough for a client to unlock with.
pub struct AccountKeys {
    pub private_key: String,
    pub public_key: String,
    pub v2: Option<AccountKeysV2>,
}

fn required(value: Option<String>, field: &str) -> Result<String> {
    match value {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ => err!(format!("The {field} field is required.")),
    }
}

impl AccountKeysData {
    /// The v2 parts must come all together or not at all: no client can unlock a partial v2 account.
    pub fn validate(self) -> Result<AccountKeys> {
        let (private_key, public_key, signed_public_key) = match self.public_key_encryption_key_pair {
            Some(pair) => (Some(pair.wrapped_private_key), Some(pair.public_key), pair.signed_public_key),
            None => (self.user_key_encrypted_account_private_key, self.account_public_key, None),
        };

        let v2 = match (signed_public_key, self.signature_key_pair, self.security_state) {
            (None, None, None) => None,
            (Some(signed_public_key), Some(signature), Some(state)) => {
                if state.security_state.len() > 10_000 {
                    err!("The field SecurityState must be a string with a maximum length of 10000.")
                }
                Some(AccountKeysV2 {
                    signed_public_key: required(Some(signed_public_key), "SignedPublicKey")?,
                    // Upstream: SignatureAlgorithm.cs
                    signature_algorithm: match signature.signature_algorithm.as_str() {
                        "ed25519" => 0,
                        "mldsa44" => 1,
                        _ => err!("Unsupported signature algorithm"),
                    },
                    signing_key: required(Some(signature.wrapped_signing_key), "WrappedSigningKey")?,
                    verifying_key: required(Some(signature.verifying_key), "VerifyingKey")?,
                    security_state: required(Some(state.security_state), "SecurityState")?,
                    security_version: state.security_version,
                })
            }
            _ => err!("The signed public key, signature key pair and security state must be sent together."),
        };

        Ok(AccountKeys {
            private_key: required(private_key, "WrappedPrivateKey")?,
            public_key: required(public_key, "PublicKey")?,
            v2,
        })
    }

    /// For the places that take `accountKeys` only from accounts that start out as v2.
    pub fn validate_v2(self) -> Result<AccountKeys> {
        let keys = self.validate()?;
        if keys.v2.is_none() {
            err!("AccountKeys are only supported for V2 encryption.")
        }
        Ok(keys)
    }
}

impl AccountKeys {
    pub fn apply(self, user: &mut User) {
        user.private_key = Some(self.private_key);
        user.public_key = Some(self.public_key);
        user.v2_keys = self.v2;
    }

    /// The public key never changes in a rotation, and neither does a v2 account's verifying key.
    // Upstream: RotateUserAccountKeysCommand.cs
    fn validate_rotation(&self, user: &User) -> Result<()> {
        if user.public_key.as_ref() != Some(&self.public_key) {
            err!("Changing the asymmetric keypair is not possible during key rotation")
        }

        let Some(v2) = &self.v2 else {
            if user.v2_keys.is_some() {
                err!("Cannot downgrade an account from v2 to v1 encryption during key rotation")
            }
            if enc_string_type(&self.private_key) != Some(ENC_TYPE_AES_CBC_256_HMAC_SHA256) {
                err!("The provided account private key was not wrapped with AES-256-CBC-HMAC")
            }
            return Ok(());
        };

        if enc_string_type(&self.private_key) != Some(ENC_TYPE_COSE_ENCRYPT0) || enc_string_type(&v2.signing_key) != Some(ENC_TYPE_COSE_ENCRYPT0) {
            err!("The provided account keys are not wrapped with a v2 user key")
        }
        if user.v2_keys.as_ref().is_some_and(|current| current.verifying_key != v2.verifying_key) {
            err!("Changing the verifying key is not possible during key rotation")
        }
        Ok(())
    }
}

/// What a v1 user key encrypts with.
const ENC_TYPE_AES_CBC_256_HMAC_SHA256: &str = "2";
/// What a v2 user key encrypts with.
const ENC_TYPE_COSE_ENCRYPT0: &str = "7";

/// The number before the first `.` of an EncString.
fn enc_string_type(enc_string: &str) -> Option<&str> {
    enc_string.split_once('.').map(|(enc_type, _)| enc_type)
}

/// The parts of a user's decryption options that depend on key ids and v2 upgrades. They are left
/// out when unset, like Bitwarden does. `pascal_case` is for the token response.
pub fn add_user_key_options(user: &User, options: &mut Value, pascal_case: bool) {
    let name = |camel: &str| {
        if pascal_case {
            crate::util::upcase_first(camel)
        } else {
            camel.to_string()
        }
    };
    if let Some(key_id) = &user.key_id {
        options[name("userKeyId")] = json!(key_id);
        if options[name("masterPasswordUnlock")].is_object() {
            options[name("masterPasswordUnlock")][name("containedKeyId")] = json!(key_id);
        }
    }
    if let Some(token) = &user.v2_upgrade_token {
        options[name("v2UpgradeToken")] = json!(token);
    }
}

async fn get_user_keys(Path(uuid): Path<Uuid>, _headers: Headers) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;
    match User::get(&conn, uuid).await? {
        Some(user) => Ok(Json(user.public_keys_json())),
        None => err!("User doesn't exist"),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserKeyIdData {
    user_key_id: KeyId,
}

/// Records the user key's id for an account that predates key ids. Afterwards only a rotation
/// changes it.
async fn post_user_key_id(headers: Headers, data: Json<UserKeyIdData>) -> Result<()> {
    let mut user = headers.user;
    if user.key_id.is_some() {
        err!("User key id is already set.")
    }
    user.key_id = Some(data.0.user_key_id);
    let conn = DB.get().await.ise()?;
    user.save(&conn).await
}

/// The public keys a rotation re-shares the new user key with.
// Upstream: KeyRotationDataQuery.cs
async fn get_key_rotation_data(headers: Headers) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;

    let mut organizations = Vec::new();
    for membership in UserOrganization::find_by_user(&conn, headers.user.uuid).await? {
        if membership.reset_password_key.is_some()
            && let Some(org) = Organization::get(&conn, membership.organization_uuid).await?
            && let Some(public_key) = org.public_key
        {
            organizations.push(json!({
                "organizationId": org.uuid,
                "organizationName": org.name,
                "organizationPublicKey": public_key,
                "object": "organizationPasswordResetKeyData",
            }));
        }
    }

    let mut emergency_access = Vec::new();
    for access in EmergencyAccess::find_all_by_grantor_uuid(&conn, headers.user.uuid).await? {
        if access.key_encrypted.is_some()
            && let Some(grantee_uuid) = access.grantee_uuid
            && let Some(grantee) = User::get(&conn, grantee_uuid).await?
            && let Some(public_key) = grantee.public_key
        {
            emergency_access.push(json!({
                "id": access.uuid,
                "granteeId": grantee.uuid,
                "granteeName": grantee.name,
                "granteeEmail": grantee.email,
                "publicKey": public_key,
                "object": "emergencyAccessKeyData",
            }));
        }
    }

    Ok(Json(json!({
        "organizationPasswordResetKeyData": organizations,
        "emergencyAccessKeyData": emergency_access,
        // Trusted devices and passkey unlock are not supported
        "trustedDeviceKeyData": [],
        "passkeyKeyData": [],
        "object": "keyRotationData",
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotateAccountData {
    ciphers: Vec<CipherData>,
    folders: Vec<UpdateFolderData>,
    sends: Vec<super::sends::SendData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotateEmergencyAccessData {
    id: Uuid,
    key_encrypted: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotateResetPasswordData {
    organization_id: Uuid,
    /// Absent in a v1 to v2 upgrade, which keeps the key the organization already has.
    reset_password_key: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct V2UpgradeToken {
    wrapped_user_key1: String,
    wrapped_user_key2: String,
}

/// The new user key for everyone it is shared with, in both rotation endpoints.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CommonUnlockData {
    #[serde(default)]
    emergency_access_unlock_data: Vec<RotateEmergencyAccessData>,
    #[serde(default)]
    organization_account_recovery_unlock_data: Vec<RotateResetPasswordData>,
    v2_upgrade_token: Option<V2UpgradeToken>,
}

/// Body of `rotate-user-account-keys`, which also sets a new master password.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotateAccountKeysData {
    account_unlock_data: RotateAccountUnlockData,
    account_keys: AccountKeysData,
    account_data: RotateAccountData,
    old_master_key_authentication_hash: String,
    old_user_key_id: Option<KeyId>,
    new_user_key_id: Option<KeyId>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotateAccountUnlockData {
    master_password_unlock_data: RotateMasterPasswordData,
    #[serde(flatten)]
    common: CommonUnlockData,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotateMasterPasswordData {
    kdf_type: i32,
    kdf_iterations: i32,
    kdf_parallelism: Option<i32>,
    kdf_memory: Option<i32>,
    email: String,
    master_key_authentication_hash: String,
    master_key_encrypted_user_key: String,
    contained_key_id: Option<KeyId>,
}

/// Body of `rotate-user-keys`, which keeps the master password.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RotateUserKeysData {
    wrapped_account_cryptographic_state: AccountKeysData,
    unlock_data: CommonUnlockData,
    account_data: RotateAccountData,
    unlock_method_data: UnlockMethodData,
    old_user_key_id: Option<KeyId>,
    new_user_key_id: Option<KeyId>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UnlockMethodData {
    unlock_method: i32,
    master_password_unlock_data: Option<MasterPasswordUnlockData>,
}

// Upstream: UnlockMethod.cs
const UNLOCK_METHOD_MASTER_PASSWORD: i32 = 1;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MasterPasswordUnlockData {
    kdf: KdfData,
    salt: String,
    master_key_wrapped_user_key: String,
    contained_key_id: Option<KeyId>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KdfData {
    kdf_type: i32,
    iterations: i32,
    memory: Option<i32>,
    parallelism: Option<i32>,
}

/// Everything a rotation replaces, whichever endpoint it came through.
struct Rotation {
    account_keys: AccountKeys,
    account_data: RotateAccountData,
    unlock_data: CommonUnlockData,
    old_user_key_id: Option<KeyId>,
    new_user_key_id: Option<KeyId>,
    /// The new user key, wrapped by the master key.
    wrapped_user_key: String,
    contained_key_id: Option<KeyId>,
    new_password_hash: Option<String>,
}

async fn post_rotate_account_keys(conn: AutoTxn, headers: Headers, data: Json<RotateAccountKeysData>) -> Result<()> {
    let data = data.0;
    let user = &headers.user;
    let RotateAccountUnlockData {
        master_password_unlock_data: unlock,
        mut common,
    } = data.account_unlock_data;

    if !user.check_valid_password(&data.old_master_key_authentication_hash) {
        err!("Invalid password")
    }

    // The KDF settings and email are not rotated; refuse if the client tries to change them,
    // which would leave the account in an inconsistent state.
    if (user.client_kdf_type, user.client_kdf_iter, user.client_kdf_memory, user.client_kdf_parallelism)
        != (unlock.kdf_type, unlock.kdf_iterations, unlock.kdf_memory, unlock.kdf_parallelism)
        || user.email != unlock.email
    {
        err!("Changing the kdf variant or email is not supported during key rotation")
    }

    // The new password ends every other session, so none is left that needs the token.
    common.v2_upgrade_token = None;

    rotate(
        conn,
        headers,
        Rotation {
            account_keys: data.account_keys.validate()?,
            account_data: data.account_data,
            unlock_data: common,
            old_user_key_id: data.old_user_key_id,
            new_user_key_id: data.new_user_key_id,
            wrapped_user_key: unlock.master_key_encrypted_user_key,
            contained_key_id: unlock.contained_key_id,
            new_password_hash: Some(unlock.master_key_authentication_hash),
        },
    )
    .await
}

async fn post_rotate_user_keys(conn: AutoTxn, headers: Headers, data: Json<RotateUserKeysData>) -> Result<()> {
    let data = data.0;
    let user = &headers.user;

    let unlock = match data.unlock_method_data {
        UnlockMethodData {
            unlock_method: UNLOCK_METHOD_MASTER_PASSWORD,
            master_password_unlock_data: Some(unlock),
        } => unlock,
        _ => err!("Only accounts that unlock with a master password can rotate their keys"),
    };
    if user.password_hash.is_empty() || user.akey.is_empty() {
        err!("User is in an invalid state for master password key rotation.")
    }
    if unlock.salt != user.email {
        err!("Invalid master password salt.")
    }
    if (user.client_kdf_type, user.client_kdf_iter, user.client_kdf_memory, user.client_kdf_parallelism)
        != (unlock.kdf.kdf_type, unlock.kdf.iterations, unlock.kdf.memory, unlock.kdf.parallelism)
    {
        err!("Invalid KDF settings.")
    }

    rotate(
        conn,
        headers,
        Rotation {
            account_keys: data.wrapped_account_cryptographic_state.validate_v2()?,
            account_data: data.account_data,
            unlock_data: data.unlock_data,
            old_user_key_id: data.old_user_key_id,
            new_user_key_id: data.new_user_key_id,
            wrapped_user_key: unlock.master_key_wrapped_user_key,
            contained_key_id: unlock.contained_key_id,
            new_password_hash: None,
        },
    )
    .await
}

/// Replaces the user key and everything encrypted with it. All of it happens in one transaction,
/// and an item missing from the request refuses the rotation: it would be lost with the old key.
async fn rotate(conn: AutoTxn, headers: Headers, data: Rotation) -> Result<()> {
    let Rotation {
        account_keys,
        account_data,
        unlock_data,
        ..
    } = data;
    let mut user = headers.user;

    if let (Some(current), Some(old)) = (&user.key_id, &data.old_user_key_id)
        && current != old
    {
        err_code!("The user key being rotated is not the current user key. Sync and try again.", axol::http::StatusCode::Conflict)
    }
    if data.contained_key_id != data.new_user_key_id {
        err!("Invalid user key sent in master-password unlock data.")
    }
    let wrapped_user_key = required(Some(data.wrapped_user_key), "MasterKeyWrappedUserKey")?;
    account_keys.validate_rotation(&user)?;
    Cipher::validate_cipher_data(&account_data.ciphers)?;

    // An upgrade keeps the other sessions alive: they trade their v1 key for the v2 one with the token.
    let upgrade_token = match unlock_data.v2_upgrade_token {
        Some(token) if user.v2_keys.is_none() => Some(serde_json::to_value(token).ise()?),
        _ => None,
    };

    // Ids that aren't the user's are ignored, like upstream does.
    let mut folders: HashMap<Uuid, _> = account_data.folders.into_iter().map(|f| (f.id, f)).collect();
    for mut folder in Folder::find_by_user(&conn, user.uuid).await? {
        let Some(new) = folders.remove(&folder.uuid) else {
            err!("All existing folders must be included in the rotation")
        };
        folder.name = new.name;
        folder.save(&conn).await?;
    }

    let mut emergency_access: HashMap<Uuid, _> = unlock_data.emergency_access_unlock_data.into_iter().map(|e| (e.id, e.key_encrypted)).collect();
    for mut access in EmergencyAccess::find_all_by_grantor_uuid(&conn, user.uuid).await? {
        if access.key_encrypted.is_none() {
            continue;
        }
        let Some(key) = emergency_access.remove(&access.uuid).flatten() else {
            err!("All existing emergency access keys must be included in the rotation")
        };
        access.key_encrypted = Some(key);
        access.save(&conn).await?;
    }

    let mut recovery_keys: HashMap<Uuid, _> =
        unlock_data.organization_account_recovery_unlock_data.into_iter().map(|r| (r.organization_id, r.reset_password_key)).collect();
    for mut membership in UserOrganization::find_by_user(&conn, user.uuid).await? {
        if membership.reset_password_key.is_none() {
            continue;
        }
        let new_key = recovery_keys.remove(&membership.organization_uuid).flatten().filter(|key| !key.trim().is_empty());
        if upgrade_token.is_some() {
            // Re-wrapping these would need the user to trust the organization's key again, so an
            // upgrade leaves them and the organization gets the token too.
            if new_key.is_some() {
                err!("Account recovery keys cannot be rotated during a V1 to V2 upgrade rotation.")
            }
        } else if new_key.is_some() {
            membership.reset_password_key = new_key;
        } else if membership.revoked {
            // Clients don't know about an organization that revoked them, and the old one is useless now.
            membership.reset_password_key = None;
        } else {
            err!("All existing reset password keys must be included in the rotation")
        }
        membership.v2_upgrade_token.clone_from(&upgrade_token);
        membership.save(&conn).await?;
    }

    let mut sends: HashMap<Uuid, _> = account_data.sends.into_iter().filter_map(|s| Some((s.id?, s))).collect();
    for mut send in Send::find_by_user(&conn, user.uuid).await? {
        let Some(new) = sends.remove(&send.uuid) else {
            err!("All existing sends must be included in the rotation")
        };
        super::sends::apply_send_rotation(&mut send, new)?;
        send.save(&conn).await?;
    }

    // Organization items are encrypted with the organization's key, so they aren't part of this.
    let mut ciphers: HashMap<Uuid, _> = account_data.ciphers.into_iter().filter_map(|c| Some((c.id?, c))).collect();
    for mut cipher in Cipher::find_owned_by_user(&conn, user.uuid).await? {
        let Some(new) = ciphers.remove(&cipher.uuid).filter(|c| c.organization_id.is_none()) else {
            err!("All existing ciphers must be included in the rotation")
        };
        super::ciphers::apply_cipher_content(&mut cipher, new, &conn).await?;
        cipher.save(&conn).await?;
    }

    account_keys.apply(&mut user);
    user.akey = wrapped_user_key;
    // The old id names a key that is gone, so it's replaced even when the client sent no new one.
    user.key_id = data.new_user_key_id;
    let is_upgrade = upgrade_token.is_some();
    user.v2_upgrade_token = upgrade_token;
    if let Some(password_hash) = data.new_password_hash {
        user.set_password(&password_hash, None, true, None, &conn).await?;
    } else if !is_upgrade {
        user.reset_security_stamp(&conn).await?;
    }
    user.save(&conn).await?;

    let conn = conn.commit().await?;

    // The session that issued the rotation is spared. On an upgrade the reason tells the others
    // to sync instead of logging out.
    ws_users().send_logout_with_reason(&user, &conn, Some(headers.device.uuid), is_upgrade.then_some(LogOutReason::KeyRotation)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use uuid::Uuid;

    use crate::{
        db::{DB, UserOrganization},
        test_harness::TestClient,
    };

    const KEY_ID: &str = "00112233445566778899aabbccddeeff";
    const NEW_KEY_ID: &str = "ffeeddccbbaa99887766554433221100";

    fn v2_keys(client: &TestClient, suffix: &str) -> Value {
        json!({
            "userKeyEncryptedAccountPrivateKey": format!("7.private{suffix}"),
            "accountPublicKey": client.public_key,
            "publicKeyEncryptionKeyPair": {
                "wrappedPrivateKey": format!("7.private{suffix}"),
                "publicKey": client.public_key,
                "signedPublicKey": "signedpublickey",
            },
            "signatureKeyPair": {
                "signatureAlgorithm": "mldsa44",
                "wrappedSigningKey": format!("7.signing{suffix}"),
                "verifyingKey": "verifyingkey",
            },
            "securityState": { "securityState": "signedstate", "securityVersion": 2 },
        })
    }

    fn kdf() -> Value {
        json!({ "kdfType": 0, "iterations": 600_000, "memory": null, "parallelism": null })
    }

    fn registration(client: &TestClient, account_keys: Value) -> Value {
        json!({
            "email": client.email,
            "masterPasswordAuthentication": { "kdf": kdf(), "salt": client.email, "masterPasswordAuthenticationHash": client.master_password_hash },
            "masterPasswordUnlock": { "kdf": kdf(), "salt": client.email, "masterKeyWrappedUserKey": client.akey, "containedKeyId": KEY_ID },
            "accountKeys": account_keys,
        })
    }

    async fn v2_client() -> TestClient {
        let mut client = TestClient::new().await;
        client.post("/identity/accounts/register/finish", registration(&client, v2_keys(&client, "1"))).await.assert_ok();
        client.login().await;
        client
    }

    fn blob(content: &str) -> Value {
        json!({ "format_version": "cipher-blob-v1", "wrapped_cek": "7.cek", "envelope": content })
    }

    fn blob_cipher(content: &str) -> Value {
        json!({ "type": 1, "data": blob(content).to_string(), "key": "7.cipherkey", "encryptedByKeyId": KEY_ID, "favorite": true })
    }

    #[track_caller]
    fn assert_blob(cipher: &Value, content: &str) {
        let data: Value = serde_json::from_str(cipher["data"].as_str().expect("data is a string")).unwrap();
        assert_eq!(data, blob(content));
        for key in ["name", "notes", "fields", "passwordHistory", "login"] {
            assert!(cipher[key].is_null(), "{key} should be null on a blob: {cipher}");
        }
        assert_eq!(cipher["type"], 1);
        assert!(cipher["key"].as_str().unwrap().starts_with("7."), "{cipher}");
    }

    async fn sync(client: &TestClient) -> Value {
        let resp = client.get("/api/sync").await;
        resp.assert_ok();
        resp.json()
    }

    #[tokio::test]
    async fn v2_registration_returns_its_keys() {
        let client = v2_client().await;

        let sync = sync(&client).await;
        let keys = &sync["profile"]["accountKeys"];
        assert_eq!(keys["publicKeyEncryptionKeyPair"]["wrappedPrivateKey"], "7.private1");
        assert_eq!(keys["publicKeyEncryptionKeyPair"]["signedPublicKey"], "signedpublickey");
        assert_eq!(keys["signatureKeyPair"]["wrappedSigningKey"], "7.signing1");
        assert_eq!(keys["signatureKeyPair"]["verifyingKey"], "verifyingkey");
        assert_eq!(keys["securityState"], json!({ "securityState": "signedstate", "securityVersion": 2 }));
        assert_eq!(sync["userDecryption"]["userKeyId"], KEY_ID);
        assert_eq!(sync["userDecryption"]["masterPasswordUnlock"]["containedKeyId"], KEY_ID);

        let form = [
            ("grant_type", "password"),
            ("username", client.email.as_str()),
            ("password", client.master_password_hash.as_str()),
            ("scope", "api offline_access"),
            ("client_id", "mobile"),
            ("device_identifier", client.device_id.as_str()),
            ("device_name", "phone"),
            ("device_type", "0"),
        ];
        let token = client.post_form("/identity/connect/token", &form).await.json();
        assert_eq!(&token["AccountKeys"], keys);
        assert_eq!(token["UserDecryptionOptions"]["UserKeyId"], KEY_ID);
        assert_eq!(token["UserDecryptionOptions"]["MasterPasswordUnlock"]["ContainedKeyId"], KEY_ID);

        // Other users see the public halves only.
        let other = TestClient::register_and_login().await;
        let resp = other.get(&format!("/api/users/{}/keys", client.user_id.unwrap())).await;
        resp.assert_ok();
        assert_eq!(
            resp.json(),
            json!({ "publicKey": client.public_key, "signedPublicKey": "signedpublickey", "verifyingKey": "verifyingkey", "object": "publicKeys" })
        );
    }

    #[tokio::test]
    async fn incomplete_v2_keys_are_refused() {
        for missing in ["signatureKeyPair", "securityState"] {
            let client = TestClient::new().await;
            let mut keys = v2_keys(&client, "1");
            keys.as_object_mut().unwrap().remove(missing);
            client.post("/identity/accounts/register/finish", registration(&client, keys)).await.assert_status(400);
        }
    }

    #[tokio::test]
    async fn existing_keys_cannot_be_replaced() {
        let client = v2_client().await;
        client.post("/api/accounts/keys", json!({ "encryptedPrivateKey": "2.x|y", "publicKey": "other" })).await.assert_status(400);
        assert_eq!(sync(&client).await["profile"]["privateKey"], "7.private1");
    }

    #[tokio::test]
    async fn blob_ciphers_round_trip() {
        let client = v2_client().await;

        let resp = client.post("/api/ciphers", blob_cipher("one")).await;
        resp.assert_ok();
        let created = resp.json();
        assert_blob(&created, "one");
        assert_eq!(created["favorite"], true);

        let id = created["id"].as_str().unwrap();
        let mut update = blob_cipher("two");
        update["lastKnownRevisionDate"] = created["revisionDate"].clone();
        let resp = client.put(&format!("/api/ciphers/{id}"), update).await;
        resp.assert_ok();
        assert_blob(&resp.json(), "two");
        assert_blob(&client.get(&format!("/api/ciphers/{id}")).await.json(), "two");

        let import = json!({ "ciphers": [blob_cipher("three")], "folders": [], "folderRelationships": [] });
        client.post("/api/ciphers/import", import).await.assert_ok();

        let sync = sync(&client).await;
        assert_eq!(sync["ciphers"].as_array().unwrap().len(), 2);
        assert_blob(&sync["ciphers"][0], "two");
        assert_blob(&sync["ciphers"][1], "three");
    }

    #[tokio::test]
    async fn field_level_ciphers_still_need_a_name() {
        let client = TestClient::register_and_login().await;
        let resp = client.post("/api/ciphers", json!({ "type": 1, "login": {} })).await;
        resp.assert_status(400);
        assert!(resp.body.contains("The Name field is required."), "{}", resp.body);
        client.post("/api/ciphers", json!({ "type": 1, "data": "{\"username\":\"2.u|mac\"}" })).await.assert_status(400);
    }

    #[tokio::test]
    async fn ciphers_encrypted_with_another_key_are_refused() {
        let client = v2_client().await;
        let mut cipher = blob_cipher("stale");
        cipher["encryptedByKeyId"] = json!(NEW_KEY_ID);
        client.post("/api/ciphers", cipher).await.assert_status(400);
        assert_eq!(sync(&client).await["ciphers"], json!([]));
    }

    #[tokio::test]
    async fn key_id_can_be_reported_once() {
        let client = TestClient::register_and_login().await;
        assert!(sync(&client).await["userDecryption"].get("userKeyId").is_none());
        let path = "/api/accounts/key-management/user-key-id";
        assert!(client.post(path, json!({ "userKeyId": "NOT-A-KEY-ID" })).await.status >= 400);
        client.post(path, json!({ "userKeyId": KEY_ID })).await.assert_ok();
        client.post(path, json!({ "userKeyId": NEW_KEY_ID })).await.assert_status(400);
        assert_eq!(sync(&client).await["userDecryption"]["userKeyId"], KEY_ID);
    }

    /// A `rotate-user-keys` body for an account with one cipher and one folder.
    fn rotation(client: &TestClient, cipher_id: &str, folder_id: &str, old_key_id: Value) -> Value {
        json!({
            "wrappedAccountCryptographicState": v2_keys(client, "2"),
            "unlockData": {
                "emergencyAccessUnlockData": [],
                "organizationAccountRecoveryUnlockData": [],
                "passkeyUnlockData": [],
                "deviceKeyUnlockData": [],
                "v2UpgradeToken": { "wrappedUserKey1": "7.one", "wrappedUserKey2": "2.two" },
            },
            "accountData": {
                "ciphers": [{ "id": cipher_id, "type": 1, "data": blob("rotated").to_string(), "key": "7.newcipherkey" }],
                "folders": [{ "id": folder_id, "name": "7.newname" }],
                "sends": [],
            },
            "unlockMethodData": {
                "unlockMethod": 1,
                "masterPasswordUnlockData": {
                    "kdf": kdf(), "salt": client.email, "masterKeyWrappedUserKey": "7.newuserkey", "containedKeyId": NEW_KEY_ID,
                },
            },
            "oldUserKeyId": old_key_id,
            "newUserKeyId": NEW_KEY_ID,
        })
    }

    const ROTATE: &str = "/api/accounts/key-management/rotate-user-keys";

    #[tokio::test]
    async fn v1_account_upgrades_to_v2() {
        let client = TestClient::register_and_login().await;
        let folder_id = client.create_folder("2.name|mac").await;
        let cipher_id = client.create_login_cipher("2.login|mac").await["id"].as_str().unwrap().to_string();

        client.post(ROTATE, rotation(&client, &cipher_id, &folder_id, Value::Null)).await.assert_ok();

        // The session survives, and is told how to get from the old user key to the new one.
        let after = sync(&client).await;
        assert_eq!(after["profile"]["key"], "7.newuserkey");
        assert_eq!(after["profile"]["accountKeys"]["signatureKeyPair"]["wrappedSigningKey"], "7.signing2");
        assert_eq!(after["userDecryption"]["userKeyId"], NEW_KEY_ID);
        assert_eq!(after["userDecryption"]["v2UpgradeToken"], json!({ "wrappedUserKey1": "7.one", "wrappedUserKey2": "2.two" }));
        assert_eq!(after["folders"][0]["name"], "7.newname");
        assert_blob(&after["ciphers"][0], "rotated");

        // Rotating a v2 account again is not an upgrade: it ends the sessions and drops the token.
        client.post(ROTATE, rotation(&client, &cipher_id, &folder_id, json!(NEW_KEY_ID))).await.assert_ok();
        client.get("/api/sync").await.assert_status(401);
        let mut client = client;
        client.login().await;
        assert!(sync(&client).await["userDecryption"].get("v2UpgradeToken").is_none());
    }

    #[tokio::test]
    async fn unsafe_rotations_change_nothing() {
        let client = v2_client().await;
        let folder_id = client.create_folder("7.name").await;
        let cipher_id = client.post("/api/ciphers", blob_cipher("kept")).await.json()["id"].as_str().unwrap().to_string();
        let before = sync(&client).await;
        let valid = rotation(&client, &cipher_id, &folder_id, json!(KEY_ID));

        type Change = fn(&mut Value);
        let cases: [(&str, u16, Change); 8] = [
            ("missing cipher", 400, |r| r["accountData"]["ciphers"] = json!([])),
            ("missing folder", 400, |r| r["accountData"]["folders"] = json!([])),
            ("stale key", 409, |r| r["oldUserKeyId"] = json!(NEW_KEY_ID)),
            ("unlock data for another key", 400, |r| r["newUserKeyId"] = json!(KEY_ID)),
            ("other public key", 400, |r| {
                r["wrappedAccountCryptographicState"]["publicKeyEncryptionKeyPair"]["publicKey"] = json!("other");
            }),
            ("other verifying key", 400, |r| r["wrappedAccountCryptographicState"]["signatureKeyPair"]["verifyingKey"] = json!("other")),
            ("keys wrapped with a v1 key", 400, |r| {
                r["wrappedAccountCryptographicState"]["publicKeyEncryptionKeyPair"]["wrappedPrivateKey"] = json!("2.private|mac");
            }),
            ("no v2 keys", 400, |r| {
                r["wrappedAccountCryptographicState"] = json!({ "userKeyEncryptedAccountPrivateKey": "2.p|mac", "accountPublicKey": "testpublickey" });
            }),
        ];
        for (name, status, change) in cases {
            let mut body = valid.clone();
            change(&mut body);
            let resp = client.post(ROTATE, body).await;
            assert_eq!(resp.status, status, "{name}: {}", resp.body);
            let after = sync(&client).await;
            for key in ["profile", "ciphers", "folders", "userDecryption"] {
                assert_eq!(after[key], before[key], "{name} changed {key}");
            }
        }

        client.post(ROTATE, valid).await.assert_ok();
    }

    /// Everyone the user key is shared with has to be able to use the account after a rotation.
    #[tokio::test]
    async fn rotation_covers_emergency_contacts_and_account_recovery() {
        let mut client = TestClient::register_and_login().await;
        let folder_id = client.create_folder("2.name|mac").await;
        let cipher_id = client.create_login_cipher("2.login|mac").await["id"].as_str().unwrap().to_string();
        let grantee = TestClient::register_and_login().await;
        let access_id = client.add_emergency_contact(&grantee, 0).await;
        let org_id = client.create_org("Recovery").await["id"].as_str().unwrap().to_string();
        let org_uuid: Uuid = org_id.parse().unwrap();
        let user_uuid = client.user_id.unwrap();

        // Enrolling through the API needs mail to be configured.
        {
            let conn = DB.get().await.unwrap();
            let mut membership = UserOrganization::get(&conn, user_uuid, org_uuid).await.unwrap().unwrap();
            membership.reset_password_key = Some("4.v1recovery".into());
            membership.save(&conn).await.unwrap();
        }
        let membership = async || UserOrganization::get(&DB.get().await.unwrap(), user_uuid, org_uuid).await.unwrap().unwrap();

        let data = client.get("/api/accounts/key-management/key-rotation-data").await.json();
        assert_eq!(data["organizationPasswordResetKeyData"][0]["organizationId"], org_id);
        assert_eq!(data["emergencyAccessKeyData"][0]["id"], access_id.to_string());
        assert_eq!(data["emergencyAccessKeyData"][0]["publicKey"], grantee.public_key);

        // An upgrade re-shares with emergency contacts, but not with organizations.
        let mut upgrade = rotation(&client, &cipher_id, &folder_id, Value::Null);
        client.post(ROTATE, upgrade.clone()).await.assert_status(400);
        upgrade["unlockData"]["emergencyAccessUnlockData"] = json!([{ "id": access_id, "keyEncrypted": "4.contact", "type": 0, "waitTimeDays": 1 }]);
        let mut with_recovery = upgrade.clone();
        with_recovery["unlockData"]["organizationAccountRecoveryUnlockData"] = json!([{ "organizationId": org_id, "resetPasswordKey": "4.v2recovery" }]);
        client.post(ROTATE, with_recovery).await.assert_status(400);
        assert!(membership().await.v2_upgrade_token.is_none());
        client.post(ROTATE, upgrade.clone()).await.assert_ok();
        let upgraded = membership().await;
        assert_eq!(upgraded.reset_password_key.as_deref(), Some("4.v1recovery"));
        assert!(upgraded.v2_upgrade_token.is_some(), "the organization needs the token to get from the v1 key to the v2 one");

        // Any later rotation has the v2 key to share, and must do so.
        let mut again = upgrade;
        again["oldUserKeyId"] = json!(NEW_KEY_ID);
        client.post(ROTATE, again.clone()).await.assert_status(400);
        again["unlockData"]["organizationAccountRecoveryUnlockData"] = json!([{ "organizationId": org_id, "resetPasswordKey": "4.v2recovery" }]);
        client.post(ROTATE, again.clone()).await.assert_ok();
        let rotated = membership().await;
        assert_eq!(rotated.reset_password_key.as_deref(), Some("4.v2recovery"));
        assert!(rotated.v2_upgrade_token.is_none());

        // Someone revoked can still rotate, although clients don't list that organization.
        client.sql("UPDATE user_organizations SET revoked = true WHERE user_uuid = $1", &[&user_uuid]).await;
        again["unlockData"]["organizationAccountRecoveryUnlockData"] = json!([]);
        client.login().await;
        client.post(ROTATE, again).await.assert_ok();
        assert!(membership().await.reset_password_key.is_none());

        // The items are intact for a fresh login.
        client.login().await;
        assert_blob(&sync(&client).await["ciphers"][0], "rotated");
    }
}
