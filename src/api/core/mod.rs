pub mod accounts;
mod ciphers;
mod emergency_access;
mod events;
mod folders;
mod key_management;
mod organizations;
mod public;
mod sends;
pub mod two_factor;

pub use ciphers::CipherData;
pub use key_management::add_user_key_options;

use axol::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub use events::post_events_collect;

use crate::{
    CONFIG,
    api::{UpdateType, ws_users},
    auth::Headers,
    config::PUBLIC_NO_TRAILING_SLASH,
    db::DB,
    util::get_reqwest_client,
};

pub fn route() -> Router {
    let mut router = Router::new()
        .get("/settings/domains", get_eq_domains)
        .post("/settings/domains", post_eq_domains)
        .put("/settings/domains", post_eq_domains)
        .get("/hibp/breach", hibp_breach)
        .get("/alive", now)
        .get("/now", now)
        .get("/version", version)
        .get("/config", config)
        .get("/organizations/:org_uuid/events", events::get_org_events)
        .get("/ciphers/:uuid/events", events::get_cipher_events)
        .get("/organizations/:org_uuid/users/:user_id/events", events::get_user_events)
        .get("/folders", folders::get_folders)
        .get("/folders/:uuid", folders::get_folder)
        .post("/folders", folders::post_folders)
        .post("/folders/:uuid", folders::put_folder)
        .put("/folders/:uuid", folders::put_folder)
        .delete("/folders/:uuid", folders::delete_folder)
        .post("/folders/:uuid/delete", folders::delete_folder)
        .delete("/folders", folders::delete_folder_selected)
        .delete("/folders/all", folders::delete_all_folders)
        .get("/webauthn", empty_list)
        .get("/notifications", empty_list)
        .get("/devices/knowndevice/:email/:uuid", accounts::get_known_device_from_path)
        .get("/devices/knowndevice", accounts::get_known_device)
        .post("/devices/identifier/:uuid/token", accounts::put_device_token)
        .put("/devices/identifier/:uuid/token", accounts::put_device_token)
        .put("/devices/identifier/:uuid/clear-token", accounts::put_clear_device_token)
        .post("/devices/identifier/:uuid/clear-token", accounts::put_clear_device_token)
        .post("/public/organization/import", public::ldap_import);

    router = ciphers::route(router);
    router = accounts::route(router);
    router = key_management::route(router);
    router = two_factor::route(router);
    router = sends::route(router);
    router = organizations::route(router);
    router = emergency_access::route(router);
    router
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct GlobalDomain {
    r#type: i32,
    domains: Vec<String>,
    excluded: bool,
}

const GLOBAL_DOMAINS: &str = include_str!("../../static/global_domains.json");

#[derive(Deserialize)]
struct GlobalDomainQuery {
    #[serde(default)]
    no_excluded: bool,
}

async fn get_eq_domains(headers: Headers, Query(query): Query<GlobalDomainQuery>) -> Json<Value> {
    let user = headers.user;

    let equivalent_domains: Vec<Vec<String>> = serde_json::from_str(&user.equivalent_domains).unwrap();
    let excluded_globals: Vec<i32> = serde_json::from_str(&user.excluded_globals).unwrap();

    let mut globals: Vec<GlobalDomain> = serde_json::from_str(GLOBAL_DOMAINS).unwrap();

    for global in &mut globals {
        global.excluded = excluded_globals.contains(&global.r#type);
    }

    if query.no_excluded {
        globals.retain(|g| !g.excluded);
    }

    Json(json!({
        "equivalentDomains": equivalent_domains,
        "globalEquivalentDomains": globals,
        "object": "domains",
    }))
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct EquivDomainData {
    excluded_global_equivalent_domains: Option<Vec<i32>>,
    equivalent_domains: Option<Vec<Vec<String>>>,
}

async fn post_eq_domains(headers: Headers, data: Json<EquivDomainData>) -> Result<Json<Value>> {
    let data: EquivDomainData = data.0;

    let excluded_globals = data.excluded_global_equivalent_domains.unwrap_or_default();
    let equivalent_domains = data.equivalent_domains.unwrap_or_default();

    let mut user = headers.user;
    use serde_json::to_string;

    user.excluded_globals = to_string(&excluded_globals).unwrap_or_else(|_| "[]".to_string());
    user.equivalent_domains = to_string(&equivalent_domains).unwrap_or_else(|_| "[]".to_string());

    let conn = DB.get().await.ise()?;
    user.save(&conn).await?;

    ws_users().send_user_update(UpdateType::SyncSettings, &conn, &user).await?;

    Ok(Json(json!({})))
}

#[derive(Deserialize)]
struct HibpQuery {
    username: String,
}

async fn hibp_breach(
    Query(HibpQuery {
        username,
    }): Query<HibpQuery>,
    _headers: Headers,
) -> Result<Json<Value>> {
    let username: String = url::form_urlencoded::byte_serialize(username.as_bytes()).collect();
    let url = format!("https://haveibeenpwned.com/api/v3/breachedaccount/{username}?truncateResponse=false&includeUnverified=false");

    if let Some(api_key) = &CONFIG.settings.hibp_api_key {
        let hibp_client = get_reqwest_client();

        let res = hibp_client.get(&url).header("hibp-api-key", api_key).send().await.ise()?;

        // If we get a 404, return a 404, it means no breached accounts
        if res.status() == 404 {
            return Err(Error::NotFound);
        }

        let value: Value = res.error_for_status().ise()?.json().await.ise()?;
        Ok(Json(value))
    } else {
        Ok(Json(json!([{
            "name": "HaveIBeenPwned",
            "title": "Manual HIBP Check",
            "domain": "haveibeenpwned.com",
            "breachDate": "2019-08-18T00:00:00Z",
            "addedDate": "2019-08-18T00:00:00Z",
            "description": format!("Go to: <a href=\"https://haveibeenpwned.com/account/{username}\" target=\"_blank\" rel=\"noreferrer\">https://haveibeenpwned.com/account/{username}</a> for a manual check.<br/><br/>HaveIBeenPwned API key not set!<br/>Go to <a href=\"https://haveibeenpwned.com/API/Key\" target=\"_blank\" rel=\"noreferrer\">https://haveibeenpwned.com/API/Key</a> to purchase an API key from HaveIBeenPwned.<br/><br/>"),
            "logoPath": "vw_static/hibp.png",
            "pwnCount": 0,
            "dataClasses": [
                "Error - No API key set!"
            ]
        }])))
    }
}

async fn now() -> Json<String> {
    Json(crate::util::format_date(&chrono::Utc::now()))
}

/// Answers for lists of things we don't have, which clients load without checking whether the
/// server supports them: login passkeys and the notification center.
async fn empty_list(_headers: Headers) -> Json<Value> {
    Json(json!({
        "data": [],
        "object": "list",
        "continuationToken": null,
    }))
}

// The Bitwarden server version we claim to be. Clients turn features on and off by it.
const VW_VERSION: &str = "2026.6.0";

async fn version() -> Json<&'static str> {
    Json(VW_VERSION)
}

async fn config() -> Json<Value> {
    let feature_states: serde_json::Map<String, Value> = CONFIG.settings.client_feature_flags.iter().map(|flag| (flag.clone(), json!(true))).collect();
    let domain = &*PUBLIC_NO_TRAILING_SLASH;
    Json(json!({
        "version": VW_VERSION,
        "gitHash": option_env!("GIT_REV"),
        "server": {
          "name": "Vaultwarden",
          "url": "https://github.com/dani-garcia/vaultwarden"
        },
        "environment": {
          "vault": domain,
          "api": format!("{domain}/api"),
          "identity": format!("{domain}/identity"),
          "notifications": format!("{domain}/notifications"),
          "sso": "", // TODO?
          "cloudRegion": null,
          "fillAssistRules": null,
        },
        "settings": {
          "disableUserRegistration": CONFIG.is_signup_disabled(),
        },
        // 0 = our own websocket and the push relay, 1 = web push
        "push": {
          "pushTechnology": 0,
          "vapidPublicKey": null,
        },
        // Only for servers behind a proxy that wants its own cookie
        "communication": null,
        "featureStates": feature_states,
        "object": "config",
    }))
}

#[cfg(test)]
mod tests {
    use crate::test_harness::TestClient;

    #[tokio::test]
    async fn alive_and_now_return_timestamps() {
        let client = TestClient::new().await;
        for path in ["/api/alive", "/api/now"] {
            let resp = client.get(path).await;
            resp.assert_ok();
            assert!(resp.json().is_string(), "{path} should return a date string: {}", resp.body);
        }
    }

    #[tokio::test]
    async fn version_and_config_are_public() {
        let client = TestClient::new().await;

        client.get("/api/version").await.assert_ok();

        let config = client.get("/api/config").await;
        config.assert_ok();
        let json = config.json();
        assert_eq!(json["object"], "config");
        assert!(json["environment"]["api"].as_str().unwrap().ends_with("/api"), "config: {}", config.body);
    }

    #[tokio::test]
    async fn eq_domains_requires_auth_then_returns_domains() {
        let anon = TestClient::new().await;
        anon.get("/api/settings/domains").await.assert_status(401);

        let client = TestClient::register_and_login().await;
        let resp = client.get("/api/settings/domains").await;
        resp.assert_ok();
        assert_eq!(resp.json()["object"], "domains");
    }

    #[tokio::test]
    async fn known_device_reports_membership() {
        let client = TestClient::register_and_login().await;

        // The device created during login is known...
        let known = client.get(&format!("/api/devices/knowndevice/{}/{}", client.email, client.device_id)).await;
        known.assert_ok();
        assert_eq!(known.json(), true, "own device should be known: {}", known.body);

        // ...a random device id is not.
        let random = uuid::Uuid::new_v4();
        let unknown = client.get(&format!("/api/devices/knowndevice/{}/{random}", client.email)).await;
        unknown.assert_ok();
        assert_eq!(unknown.json(), false, "random device should be unknown: {}", unknown.body);
    }

    #[tokio::test]
    async fn unsupported_lists_are_empty() {
        let client = TestClient::register_and_login().await;
        for path in ["/api/webauthn", "/api/notifications"] {
            let resp = client.get(path).await;
            resp.assert_ok();
            assert_eq!(resp.json()["data"], serde_json::json!([]), "{path}");
        }
    }

    /// With the API key of the server, so not for everybody
    #[tokio::test]
    async fn breach_report_needs_a_login() {
        TestClient::new().await.get("/api/hibp/breach?username=a@test.example").await.assert_status(401);
        let client = TestClient::register_and_login().await;
        let report = client.get("/api/hibp/breach?username=a%2F..%2F@test.example").await;
        report.assert_ok();
        assert_eq!(report.json()[0]["name"], "HaveIBeenPwned");
    }

    #[tokio::test]
    async fn small_lists_and_device_tokens() {
        let client = TestClient::register_and_login().await;
        for path in ["/api/tasks", "/api/plans", "/api/plans/", "/api/plans/sales-tax-rates"] {
            assert!(client.get(path).await.json()["data"].is_array(), "{path}");
        }
        let device = format!("/api/devices/identifier/{}", client.device_id);
        client.put(&format!("{device}/token"), serde_json::json!({ "pushToken": "x" })).await.assert_ok();
        client.put(&format!("{device}/clear-token"), serde_json::json!(null)).await.assert_ok();
    }

    #[tokio::test]
    async fn equivalent_domains_are_kept() {
        let client = TestClient::register_and_login().await;
        let body = serde_json::json!({ "equivalentDomains": [["a.example", "b.example"]], "excludedGlobalEquivalentDomains": [2] });
        client.put("/api/settings/domains", body).await.assert_ok();
        let domains = client.get("/api/sync").await.json()["domains"].clone();
        assert_eq!(domains["equivalentDomains"], serde_json::json!([["a.example", "b.example"]]));
        let globals = client.get("/api/settings/domains").await.json()["globalEquivalentDomains"].clone();
        for global in globals.as_array().unwrap() {
            assert_eq!(global["excluded"], global["type"] == 2, "{global}");
        }
    }
}
