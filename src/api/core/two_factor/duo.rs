use axol::prelude::*;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use crate::{
    CONFIG,
    api::PasswordData,
    auth::Headers,
    db::{Conn, DB, EventType, TwoFactor, TwoFactorType, User},
    error::MapResult,
    events::log_user_event,
};

use super::{_generate_recover_code, UserVerify, duo_oidc::check_duo_keys, mint_user_verification_token};

#[derive(Clone, Serialize, Deserialize)]
struct DuoData {
    host: String,            // Duo API hostname, without a scheme
    integration_key: String, // integration key
    secret_key: String,      // secret key
}

impl DuoData {
    fn global() -> Option<Self> {
        CONFIG.duo.as_ref().map(|duo| Self {
            host: duo.server.host_str().unwrap_or_default().to_string(),
            integration_key: duo.integration_key.clone(),
            secret_key: duo.secret_key.clone(),
        })
    }
    fn msg(s: &str) -> Self {
        Self {
            host: s.into(),
            integration_key: s.into(),
            secret_key: s.into(),
        }
    }
    fn secret() -> Self {
        Self::msg("<global_secret>")
    }
    fn obscure(self) -> Self {
        let host = self.host;
        let obscure = |key: &str| key.chars().take(4).chain("************".chars()).collect();

        Self {
            host,
            integration_key: obscure(&self.integration_key),
            secret_key: obscure(&self.secret_key),
        }
    }
}

enum DuoStatus {
    Global(DuoData),
    // Using the global duo config
    User(DuoData),
    // Using the user's config
    Disabled(bool), // True if there is a global setting
}

impl DuoStatus {
    fn data(self) -> Option<DuoData> {
        match self {
            DuoStatus::Global(data) => Some(data),
            DuoStatus::User(data) => Some(data),
            DuoStatus::Disabled(_) => None,
        }
    }
}

const DISABLED_MESSAGE_DEFAULT: &str = "<To use the global Duo keys, please leave these fields untouched>";

pub async fn get_duo(headers: Headers, data: Json<PasswordData>) -> Result<Json<Value>> {
    let data: PasswordData = data.0;

    headers.user.check_valid_password_data(&data)?;
    let conn = DB.get().await.ise()?;

    let data = get_user_duo_data(headers.user.uuid, &conn).await?;

    let (enabled, data) = match data {
        DuoStatus::Global(_) => (true, Some(DuoData::secret())),
        DuoStatus::User(data) => (true, Some(data.obscure())),
        DuoStatus::Disabled(true) => (false, Some(DuoData::msg(DISABLED_MESSAGE_DEFAULT))),
        DuoStatus::Disabled(false) => (false, None),
    };

    // Duo Universal wire format: `clientId`/`clientSecret` (was `integrationKey`/`secretKey`).
    let uv_token = mint_user_verification_token(headers.user.uuid, TwoFactorType::Duo);
    let json = if let Some(data) = data {
        json!({
            "enabled": enabled,
            "host": data.host,
            "clientSecret": data.secret_key,
            "clientId": data.integration_key,
            "userVerificationToken": uv_token,
            "object": "twoFactorDuo"
        })
    } else {
        json!({
            "enabled": enabled,
            "host": null,
            "clientSecret": null,
            "clientId": null,
            "userVerificationToken": uv_token,
            "object": "twoFactorDuo"
        })
    };

    Ok(Json(json))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnableDuoData {
    #[serde(flatten)]
    verify: UserVerify,
    host: String,
    client_secret: String,
    client_id: String,
}

impl From<EnableDuoData> for DuoData {
    fn from(d: EnableDuoData) -> Self {
        Self {
            host: d.host,
            integration_key: d.client_id,
            secret_key: d.client_secret,
        }
    }
}

/// The host name out of what the user entered, if it is one of Duo's. The server sends requests there.
fn parse_duo_host(host: &str) -> Option<String> {
    let host = host.trim();
    let url = if host.contains("://") {
        Url::parse(host)
    } else {
        Url::parse(&format!("https://{host}"))
    };
    let host = url.ok()?.host_str()?.to_string();
    let is_duo = host.starts_with("api-") && (host.ends_with(".duosecurity.com") || host.ends_with(".duofederal.com"));
    is_duo.then_some(host)
}

fn check_duo_fields_custom(data: &EnableDuoData) -> bool {
    fn empty_or_default(s: &str) -> bool {
        let st = s.trim();
        st.is_empty() || s == DISABLED_MESSAGE_DEFAULT
    }

    !empty_or_default(&data.client_secret) && !empty_or_default(&data.client_id)
}

pub async fn activate_duo(headers: Headers, data: Json<EnableDuoData>) -> Result<Json<Value>> {
    let data: EnableDuoData = data.0;
    let mut user = headers.user;

    data.verify.validate(&user, TwoFactorType::Duo)?;

    let (data, data_str) = if check_duo_fields_custom(&data) {
        let mut data_req: DuoData = data.into();
        data_req.host = parse_duo_host(&data_req.host).map_res("The Duo API hostname is not valid")?;
        let data_str = serde_json::to_value(data_req.clone()).ise()?;
        check_duo_keys(data_req.integration_key.clone(), data_req.secret_key.clone(), data_req.host.clone()).await?;
        (data_req.obscure(), data_str)
    } else {
        // Without any keys the user couldn't log in anymore
        if DuoData::global().is_none() {
            err!("Enter the client ID, client secret and API hostname of your Duo application");
        }
        (DuoData::secret(), Value::Null)
    };

    let mut conn = DB.get().await.ise()?;

    let twofactor = TwoFactor::new(user.uuid, TwoFactorType::Duo, data_str);
    twofactor.save(&conn).await?;

    _generate_recover_code(&mut user, &conn).await?;

    log_user_event(EventType::UserUpdated2fa, user.uuid, headers.device.atype, Utc::now(), headers.ip, &mut conn).await?;

    Ok(Json(json!({
        "enabled": true,
        "host": data.host,
        "clientSecret": data.secret_key,
        "clientId": data.integration_key,
        "object": "twoFactorDuo"
    })))
}

async fn get_user_duo_data(uuid: Uuid, conn: &Conn) -> Result<DuoStatus> {
    // If the user doesn't have an entry, disabled
    let twofactor = match TwoFactor::find_by_user_and_type(conn, uuid, TwoFactorType::Duo).await? {
        Some(t) => t,
        None => return Ok(DuoStatus::Disabled(DuoData::global().is_some())),
    };

    // If the user has the required values, we use those
    if let Ok(data) = serde_json::from_value(twofactor.data) {
        return Ok(DuoStatus::User(data));
    }

    // Otherwise, we try to use the globals
    if let Some(global) = DuoData::global() {
        return Ok(DuoStatus::Global(global));
    }

    // If there are no globals configured, just disable it
    Ok(DuoStatus::Disabled(false))
}

/// The client ID, client secret and API hostname to use for a user
pub async fn get_duo_keys_email(email: &str, conn: &Conn) -> Result<(String, String, String)> {
    let data = match User::find_by_email(conn, email).await? {
        Some(u) => get_user_duo_data(u.uuid, conn).await?.data(),
        _ => DuoData::global(),
    }
    .map_res("Can't fetch Duo Keys")?;

    Ok((data.integration_key, data.secret_key, data.host))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use uuid::Uuid;

    use super::{get_duo_keys_email, parse_duo_host};
    use crate::{
        db::{TwoFactor, TwoFactorType, User},
        test_harness::{TestClient, run_db_test},
    };

    #[test]
    fn host_must_belong_to_duo() {
        for host in ["api-1234.duosecurity.com", " api-1234.duosecurity.com ", "https://api-1234.duosecurity.com/"] {
            assert_eq!(parse_duo_host(host).as_deref(), Some("api-1234.duosecurity.com"), "{host}");
        }
        for host in
            ["", "localhost", "duosecurity.com.example.com", "www.duosecurity.com", "api-1.example/.duosecurity.com", "x@127.0.0.1#.duosecurity.com", "<text>"]
        {
            assert_eq!(parse_duo_host(host), None, "{host}");
        }
    }

    #[tokio::test]
    async fn setup_requires_usable_keys() {
        let client = TestClient::register_and_login().await;
        let get = client.post("/api/two-factor/get-duo", json!({ "masterPasswordHash": client.master_password_hash })).await;
        get.assert_ok();
        assert_eq!(get.json()["enabled"], false, "{}", get.body);
        let token = &get.json()["userVerificationToken"];

        for (host, id, secret) in [("127.0.0.1:10899", "DIXXXXXXXXXXXXXXXXXX", "secret"), ("api-1.duosecurity.com", "", "")] {
            let body = json!({ "userVerificationToken": token, "host": host, "clientId": id, "clientSecret": secret });
            client.put("/api/two-factor/duo", body).await.assert_status(400);
        }
        assert_eq!(client.get("/api/two-factor").await.json()["data"], json!([]));

        let body = json!({ "userVerificationToken": token });
        client.delete_json("/api/two-factor/duo", body).await.assert_ok();
    }

    /// The keys of a user have to work on a server that has none of its own
    #[tokio::test]
    async fn keys_of_the_user_are_enough() {
        run_db_test(async |db| {
            let mut user = User::new(format!("duo-{}@test.example", Uuid::new_v4()));
            user.save(db.conn()).await.unwrap();
            let data = json!({ "host": "api-1.duosecurity.com", "integration_key": "id", "secret_key": "secret" });
            TwoFactor::new(user.uuid, TwoFactorType::Duo, data).save(db.conn()).await.unwrap();

            let keys = get_duo_keys_email(&user.email, db.conn()).await.unwrap();
            assert_eq!(keys, ("id".to_string(), "secret".to_string(), "api-1.duosecurity.com".to_string()));
        })
        .await;
    }
}
