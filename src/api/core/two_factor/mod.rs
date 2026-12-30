use std::net::IpAddr;

use axol::prelude::*;
use chrono::Utc;
use data_encoding::BASE32;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    CONFIG,
    api::PasswordData,
    auth::{ClientHeaders, Headers, decode_2fa_user_verification, encode_jwt, generate_2fa_user_verification_claims},
    crypto,
    db::{Conn, DB, Device, EventType, OrgPolicyType, Organization, TwoFactor, TwoFactorType, User, UserOrgType, UserOrganization},
    events::log_user_event,
    mail,
};

pub mod authenticator;
pub mod duo;
pub mod duo_oidc;
pub mod email;
pub mod webauthn;
pub mod yubikey;

pub fn route(router: Router) -> Router {
    router
        .get("/two-factor", get_twofactor)
        .post("/two-factor/get-recover", get_recover)
        .post("/two-factor/recover", recover)
        .post("/two-factor/disable", disable_twofactor)
        .put("/two-factor/disable", disable_twofactor)
        .get("/two-factor/get-device-verification-settings", get_device_verification_settings)
        .post("/two-factor/send-email-login", email::send_email_login)
        .post("/two-factor/get-email", email::get_email)
        .post("/two-factor/send-email", email::send_email)
        .put("/two-factor/email", email::email)
        .post("/two-factor/get-authenticator", authenticator::generate_authenticator)
        .post("/two-factor/authenticator", authenticator::activate_authenticator)
        .put("/two-factor/authenticator", authenticator::activate_authenticator)
        .delete("/two-factor/authenticator", delete_authenticator)
        .post("/two-factor/get-yubikey", yubikey::generate_yubikey)
        .post("/two-factor/yubikey", yubikey::activate_yubikey)
        .put("/two-factor/yubikey", yubikey::activate_yubikey)
        .delete("/two-factor/yubikey", delete_yubikey)
        .post("/two-factor/get-webauthn", webauthn::get_webauthn)
        .post("/two-factor/webauthn", webauthn::activate_webauthn)
        .put("/two-factor/webauthn", webauthn::activate_webauthn)
        .delete("/two-factor/webauthn", webauthn::delete_webauthn)
        .delete("/two-factor/webauthn/all", webauthn::delete_webauthn_all)
        .post("/two-factor/get-webauthn-challenge", webauthn::generate_webauthn_challenge)
        .post("/two-factor/get-duo", duo::get_duo)
        .post("/two-factor/duo", duo::activate_duo)
        .put("/two-factor/duo", duo::activate_duo)
        .delete("/two-factor/duo", delete_duo)
        .delete("/two-factor/email", delete_email)
}

/// Mints a `userVerificationToken` (see [`crate::auth::TwoFactorUserVerificationJwtClaims`]) bound
/// to `user_uuid` and `provider`. The setup GET endpoints (`get-authenticator`, `get-duo`, …)
/// return this once the master password is verified; the matching enable/disable request replays
/// it via [`UserVerify`].
pub fn mint_user_verification_token(user_uuid: Uuid, provider: TwoFactorType) -> String {
    encode_jwt(&generate_2fa_user_verification_claims(user_uuid, provider as i32))
}

/// Proof-of-identity fields shared by every 2FA management request. The modern web-vault sends a
/// `userVerificationToken` obtained from the setup GET; older clients send the master-password
/// hash directly. Handlers `#[serde(flatten)]` this into their request body and call
/// [`UserVerify::validate`] before mutating 2FA config. Unknown sibling fields (e.g. a webauthn
/// `id`) are ignored, so the same type works as a standalone DELETE body too.
#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct UserVerify {
    pub master_password_hash: Option<String>,
    pub user_verification_token: Option<String>,
}

impl UserVerify {
    /// Authorizes managing `provider` for `user`: a valid userVerificationToken bound to this
    /// user + provider, or (fallback for older clients) the correct master-password hash.
    pub fn validate(&self, user: &User, provider: TwoFactorType) -> Result<()> {
        if let Some(token) = self.user_verification_token.as_deref().filter(|t| !t.is_empty()) {
            let claims = decode_2fa_user_verification(token)?;
            if claims.sub != user.uuid || claims.provider != provider as i32 {
                err!("User verification failed");
            }
            return Ok(());
        }
        if let Some(hash) = self.master_password_hash.as_deref().filter(|h| !h.is_empty())
            && user.check_valid_password(hash)
        {
            return Ok(());
        }
        err!("User verification failed");
    }
}

/// Deletes a single 2FA `provider` for `user`, mirroring the generic `disable` logic: logs the
/// event and, if this was the user's last 2FA method, drops them from orgs that require 2FA.
pub async fn disable_twofactor_for_user(user: &User, type_: TwoFactorType, device_type: i32, ip: IpAddr, conn: &mut Conn) -> Result<()> {
    if let Some(twofactor) = TwoFactor::find_by_user_and_type(conn, user.uuid, type_).await? {
        twofactor.delete(conn).await?;
        Device::clear_twofactor_remember_by_user(conn, user.uuid).await?;
        log_user_event(EventType::UserDisabled2fa, user.uuid, device_type, Utc::now(), ip, conn).await?;
    }

    remove_from_orgs_requiring_2fa(user, conn).await
}

/// Drops a user without any two-step login method from the organizations that require one.
pub async fn remove_from_orgs_requiring_2fa(user: &User, conn: &Conn) -> Result<()> {
    let twofactor_disabled = TwoFactor::find_by_user_official(conn, user.uuid).await?.is_empty();

    if twofactor_disabled {
        for user_org in UserOrganization::find_by_user_and_policy(conn, user.uuid, OrgPolicyType::TwoFactorAuthentication).await?.into_iter() {
            if user_org.atype < UserOrgType::Admin {
                if CONFIG.mail_enabled() {
                    let org = Organization::get(conn, user_org.organization_uuid).await?.ok_or(Error::NotFound)?;
                    mail::send_2fa_removed_from_org(&user.email, &org.name).await?;
                }
                user_org.delete(conn).await?;
            }
        }
    }

    Ok(())
}

/// Shared handler for the per-provider `DELETE /two-factor/{provider}` endpoints. The modern
/// web-vault disables a method this way (authorized by a userVerificationToken) instead of the
/// legacy generic `POST /two-factor/disable`.
async fn delete_provider(headers: Headers, verify: UserVerify, type_: TwoFactorType) -> Result<Json<Value>> {
    let user = headers.user;
    verify.validate(&user, type_)?;
    let mut conn = DB.get().await.ise()?;
    disable_twofactor_for_user(&user, type_, headers.device.atype, headers.ip, &mut conn).await?;

    Ok(Json(json!({
        "enabled": false,
        "type": type_,
        "object": "twoFactorProvider"
    })))
}

pub async fn delete_authenticator(headers: Headers, data: Json<UserVerify>) -> Result<Json<Value>> {
    delete_provider(headers, data.0, TwoFactorType::Authenticator).await
}

pub async fn delete_yubikey(headers: Headers, data: Json<UserVerify>) -> Result<Json<Value>> {
    delete_provider(headers, data.0, TwoFactorType::YubiKey).await
}

pub async fn delete_duo(headers: Headers, data: Json<UserVerify>) -> Result<Json<Value>> {
    delete_provider(headers, data.0, TwoFactorType::Duo).await
}

pub async fn delete_email(headers: Headers, data: Json<UserVerify>) -> Result<Json<Value>> {
    delete_provider(headers, data.0, TwoFactorType::Email).await
}

pub async fn get_twofactor(headers: Headers) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;
    let twofactors = TwoFactor::find_by_user_official(&conn, headers.user.uuid).await?;
    let twofactors_json: Vec<Value> = twofactors.iter().map(TwoFactor::to_json_provider).collect();

    Ok(Json(json!({
        "data": twofactors_json,
        "object": "list",
        "continuationToken": null,
    })))
}

pub async fn get_recover(headers: Headers, data: Json<PasswordData>) -> Result<Json<Value>> {
    let data: PasswordData = data.0;
    let user = headers.user;

    user.check_valid_password_data(&data)?;

    Ok(Json(json!({
        "code": user.totp_recover,
        "object": "twoFactorRecover"
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverTwoFactor {
    master_password_hash: String,
    email: String,
    recovery_code: String,
}

pub async fn recover(client_headers: ClientHeaders, data: Json<RecoverTwoFactor>) -> Result<Json<Value>> {
    crate::ratelimit::check_limit_login(&client_headers.ip.ip)?;

    let data: RecoverTwoFactor = data.0;
    let mut conn = DB.get().await.ise()?;

    // Get the user
    let mut user = match User::find_by_email(&conn, &data.email).await? {
        Some(user) => user,
        None => err!("Username or password is incorrect. Try again."),
    };

    // Check password
    if !user.check_valid_password(&data.master_password_hash) {
        err!("Username or password is incorrect. Try again.")
    }

    // Check if recovery code is correct
    if !user.check_valid_recovery_code(&data.recovery_code) {
        err!("Recovery code is incorrect. Try again.")
    }

    remove_twofactors_by_recovery(&mut user, &conn).await?;

    log_user_event(EventType::UserRecovered2fa, user.uuid, client_headers.device_type, Utc::now(), client_headers.ip.ip, &mut conn).await?;

    Ok(Json(Value::Object(serde_json::Map::new())))
}

/// Turns two-step login off for a user who proved to have the recovery code.
pub async fn remove_twofactors_by_recovery(user: &mut User, conn: &Conn) -> Result<()> {
    TwoFactor::delete_all_by_user(conn, user.uuid).await?;

    // No device may keep skipping a second factor that is set up later
    Device::clear_twofactor_remember_by_user(conn, user.uuid).await?;

    // Remove the recovery code, not needed without twofactors
    user.totp_recover = None;
    user.save(conn).await
}

pub async fn _generate_recover_code(user: &mut User, conn: &Conn) -> Result<()> {
    if user.totp_recover.is_none() {
        let totp_recover = crypto::encode_random_bytes::<20>(BASE32);
        user.totp_recover = Some(totp_recover);
        user.save(conn).await?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisableTwoFactorData {
    master_password_hash: String,
    #[serde(deserialize_with = "serde_aux::field_attributes::deserialize_number_from_string")]
    r#type: i32,
}

pub async fn disable_twofactor(headers: Headers, data: Json<DisableTwoFactorData>) -> Result<Json<Value>> {
    let data: DisableTwoFactorData = data.0;
    let password_hash = data.master_password_hash;
    let user = headers.user;

    if !user.check_valid_password(&password_hash) {
        err!("Invalid password");
    }

    let type_ = TwoFactorType::from_repr(data.r#type).ok_or(Error::NotFound)?;
    let mut conn = DB.get().await.ise()?;

    disable_twofactor_for_user(&user, type_, headers.device.atype, headers.ip, &mut conn).await?;

    Ok(Json(json!({
        "enabled": false,
        "type": type_,
        "object": "twoFactorProvider"
    })))
}

// This function currently is just a dummy and the actual part is not implemented yet.
// This also prevents 404 errors.
//
// See the following Bitwarden PR's regarding this feature.
// https://github.com/bitwarden/clients/pull/2843
// https://github.com/bitwarden/clients/pull/2839
// https://github.com/bitwarden/server/pull/2016
//
// The HTML part is hidden via the CSS patches done via the bw_web_build repo
pub async fn get_device_verification_settings(_headers: Headers) -> Json<Value> {
    Json(json!({
        "isDeviceVerificationSectionEnabled":false,
        "unknownDeviceVerificationEnabled":false,
        "object":"deviceVerificationSettings"
    }))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use crate::test_harness::TestClient;

    async fn login(client: &TestClient, extra: &[(&str, &str)]) -> crate::test_harness::TestResponse {
        let mut form = vec![
            ("grant_type", "password"),
            ("username", client.email.as_str()),
            ("password", client.master_password_hash.as_str()),
            ("scope", "api offline_access"),
            ("client_id", "web"),
            ("device_identifier", client.device_id.as_str()),
            ("device_name", "test-harness"),
            ("device_type", "14"),
        ];
        form.extend_from_slice(extra);
        client.post_form("/identity/connect/token", &form).await
    }

    #[tokio::test]
    async fn disable_with_the_password() {
        let client = TestClient::register_and_login().await;
        client.enable_totp().await;
        for method in ["post", "put"] {
            let body = json!({ "masterPasswordHash": "wrong", "type": 0 });
            let response = match method {
                "post" => client.post("/api/two-factor/disable", body).await,
                _ => client.put("/api/two-factor/disable", body).await,
            };
            response.assert_status(400);
        }
        assert_eq!(client.get("/api/two-factor").await.json()["data"][0]["enabled"], true);

        // Old clients send the type as a string
        let body = json!({ "masterPasswordHash": client.master_password_hash, "type": "0" });
        let disabled = client.post("/api/two-factor/disable", body).await;
        disabled.assert_ok();
        assert_eq!(disabled.json(), json!({ "enabled": false, "type": 0, "object": "twoFactorProvider" }));
        login(&client, &[]).await.assert_ok();
    }

    #[tokio::test]
    async fn recovery_code_needs_password_and_code() {
        let client = TestClient::register_and_login().await;
        client.enable_totp().await;
        let code = client.post("/api/two-factor/get-recover", json!({ "masterPasswordHash": client.master_password_hash })).await.json()["code"]
            .as_str()
            .unwrap()
            .to_string();
        client.post("/api/two-factor/get-recover", json!({ "masterPasswordHash": "wrong" })).await.assert_status(400);

        for (password, code) in [("wrong", code.as_str()), (client.master_password_hash.as_str(), "WRONG")] {
            let body = json!({ "email": client.email, "masterPasswordHash": password, "recoveryCode": code });
            client.post("/api/two-factor/recover", body).await.assert_status(400);
        }
        login(&client, &[]).await.assert_status(400);
    }

    /// Every provider refuses a request without a proof of who sends it
    #[tokio::test]
    async fn management_needs_verification() {
        let client = TestClient::register_and_login().await;
        for provider in ["authenticator", "email", "duo", "yubikey", "webauthn/all"] {
            for body in [json!({}), json!({ "masterPasswordHash": "wrong" }), json!({ "userVerificationToken": "x.y.z" })] {
                client.delete_json(&format!("/api/two-factor/{provider}"), body).await.assert_status(400);
            }
        }
        for get in ["get-authenticator", "get-email", "get-duo", "get-webauthn"] {
            client.post(&format!("/api/two-factor/{get}"), json!({ "masterPasswordHash": "wrong" })).await.assert_status(400);
        }
        let other = TestClient::register_and_login().await;
        let token = other.post("/api/two-factor/get-email", json!({ "masterPasswordHash": other.master_password_hash })).await.json();
        let body = json!({ "userVerificationToken": token["userVerificationToken"] });
        client.delete_json("/api/two-factor/email", body.clone()).await.assert_status(400);
        other.delete_json("/api/two-factor/email", body).await.assert_ok();
    }

    /// The test server has neither mail nor a YubiKey account
    #[tokio::test]
    async fn providers_that_are_not_configured() {
        let client = TestClient::register_and_login().await;
        let password = json!({ "masterPasswordHash": client.master_password_hash });

        let yubikey = client.post("/api/two-factor/get-yubikey", password.clone()).await;
        yubikey.assert_status(400);
        assert!(yubikey.body.contains("Yubico support is disabled"), "{}", yubikey.body);
        let mut body = password.clone();
        body["key1"] = "cccccccccccccccccccccccccccccccccccccccccccc".into();
        body["nfc"] = false.into();
        client.put("/api/two-factor/yubikey", body).await.assert_status(400);

        let email = client.post("/api/two-factor/get-email", password.clone()).await;
        email.assert_ok();
        assert_eq!((&email.json()["enabled"], &email.json()["email"]), (&json!(false), &Value::Null));
        let mut body = password.clone();
        body["email"] = client.email.clone().into();
        client.post("/api/two-factor/send-email", body.clone()).await.assert_status(400);
        client.post("/api/two-factor/send-email-login", body.clone()).await.assert_status(400);
        body["token"] = "123456".into();
        assert!((400..500).contains(&client.put("/api/two-factor/email", body).await.status));

        assert_eq!(client.get("/api/two-factor").await.json()["data"], json!([]));
        client.get("/api/two-factor/get-device-verification-settings").await.assert_ok();
    }

    /// Removing the last security key used to leave the provider on without any key
    #[tokio::test]
    async fn security_keys_without_a_key_are_off() {
        let client = TestClient::register_and_login().await;
        client.sql("INSERT INTO twofactor (user_uuid, atype, enabled, data) VALUES ($1, 7, true, '[]')", &[&client.user_id.unwrap()]).await;
        assert_eq!(client.get("/api/two-factor").await.json()["data"], json!([]));
        login(&client, &[]).await.assert_ok();
    }

    /// `two_factor_token` is what the user typed, so nothing in it may break the server
    #[tokio::test]
    async fn odd_yubikey_codes_are_refused() {
        let client = TestClient::register_and_login().await;
        let data = r#"{"keys":["cccccccccccc"],"nfc":true}"#;
        client.sql("INSERT INTO twofactor (user_uuid, atype, enabled, data) VALUES ($1, 3, true, $2)", &[&client.user_id.unwrap(), &data]).await;
        let challenge = login(&client, &[]).await;
        challenge.assert_status(400);
        assert_eq!(challenge.json()["TwoFactorProviders2"]["3"], json!({ "Nfc": true }));
        // 44 bytes, with a character across the end of the key's id
        let split = format!("ccccccccccc\u{e9}{}", "c".repeat(31));
        for code in ["", "short", &split, &"c".repeat(44)] {
            login(&client, &[("two_factor_provider", "3"), ("two_factor_token", code)]).await.assert_status(400);
        }
    }

    fn is_challenge(response: &crate::test_harness::TestResponse) -> bool {
        response.status == 400 && response.json()["TwoFactorProviders"].is_array()
    }

    async fn remembered_login(client: &TestClient, token: &str) -> crate::test_harness::TestResponse {
        login(client, &[("twoFactorProvider", "5"), ("twoFactorToken", token)]).await
    }

    #[tokio::test]
    async fn a_remembered_device_skips_the_second_factor() {
        let client = TestClient::register_and_login().await;
        let secret = client.enable_totp().await;
        let code = crate::test_harness::totp_code(&secret, 1);
        let first = login(&client, &[("twoFactorProvider", "0"), ("twoFactorToken", &code), ("twoFactorRemember", "1")]).await;
        first.assert_ok();
        let token = first.json()["TwoFactorToken"].as_str().expect("remember token").to_string();

        let second = remembered_login(&client, &token).await;
        second.assert_ok();
        // Every login hands out the next one
        let next = second.json()["TwoFactorToken"].as_str().expect("next remember token").to_string();
        assert!(is_challenge(&remembered_login(&client, &token).await));
        assert!(is_challenge(&remembered_login(&client, "invalid").await));

        // Not on another device
        let mut other = TestClient::new().await;
        other.email = client.email.clone();
        other.master_password_hash = client.master_password_hash.clone();
        assert!(is_challenge(&remembered_login(&other, &next).await));

        // And not once two-step login was set up anew
        let next = remembered_login(&client, &next).await.json()["TwoFactorToken"].as_str().unwrap().to_string();
        let body = json!({ "masterPasswordHash": client.master_password_hash, "type": 0 });
        client.post("/api/two-factor/disable", body).await.assert_ok();
        client.enable_totp().await;
        assert!(is_challenge(&remembered_login(&client, &next).await));
    }

    #[tokio::test]
    async fn a_new_password_forgets_remembered_devices() {
        let mut client = TestClient::register_and_login().await;
        let secret = client.enable_totp().await;
        let code = crate::test_harness::totp_code(&secret, 1);
        let first = login(&client, &[("twoFactorProvider", "0"), ("twoFactorToken", &code), ("twoFactorRemember", "1")]).await.json();
        let token = first["TwoFactorToken"].as_str().unwrap().to_string();
        client.token = Some(first["access_token"].as_str().unwrap().to_string());

        let body = json!({ "masterPasswordHash": client.master_password_hash, "newMasterPasswordHash": "new", "key": "2.new|mac" });
        client.post("/api/accounts/password", body).await.assert_ok();
        client.master_password_hash = "new".into();
        assert!(is_challenge(&remembered_login(&client, &token).await));
    }

    #[tokio::test]
    async fn login_with_the_recovery_code() {
        let client = TestClient::register_and_login().await;
        client.enable_totp().await;
        let password = json!({ "masterPasswordHash": client.master_password_hash });
        let code = client.post("/api/two-factor/get-recover", password).await.json()["code"].as_str().unwrap().to_string();
        let recover = async |code: &str| login(&client, &[("twoFactorProvider", "8"), ("twoFactorToken", code)]).await;

        recover("WRONG").await.assert_status(400);
        assert!(is_challenge(&login(&client, &[]).await));
        // As the web vault shows it
        let shown: String = code.to_lowercase().as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" ");
        recover(&shown).await.assert_ok();
        // That turned two-step login off
        login(&client, &[]).await.assert_ok();
        client.enable_totp().await;
        recover(&code).await.assert_status(400);
    }
}
