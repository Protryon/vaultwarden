use anyhow::anyhow;
use axol::{Error, Result};
use chrono::{DateTime, Utc};
use log::{debug, error};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::{
    CONFIG,
    api::{LogOutReason, UpdateType},
    db::{Cipher, Conn, Device, Folder, User},
    util::{format_date, get_reqwest_client},
};

use once_cell::sync::Lazy;
use std::time::{Duration, Instant};

#[derive(Deserialize)]
struct AuthPushToken {
    access_token: String,
    expires_in: i32,
}

#[derive(Debug)]
struct LocalAuthPushToken {
    access_token: String,
    valid_until: Instant,
}

// TODO: unpanickify this file

async fn get_auth_push_token() -> Result<String> {
    let Some(push) = CONFIG.push.as_ref() else {
        return Err(Error::internal(anyhow!("failed to get push config")));
    };
    static PUSH_TOKEN: Lazy<RwLock<LocalAuthPushToken>> = Lazy::new(|| {
        RwLock::new(LocalAuthPushToken {
            access_token: String::new(),
            valid_until: Instant::now(),
        })
    });
    let push_token = PUSH_TOKEN.read().await;

    if push_token.valid_until.saturating_duration_since(Instant::now()).as_secs() > 0 {
        debug!("Auth Push token still valid, no need for a new one");
        return Ok(push_token.access_token.clone());
    }
    drop(push_token); // Drop the read lock now

    let client_id = format!("installation.{}", push.installation_id);

    let params = [("grant_type", "client_credentials"), ("scope", "api.push"), ("client_id", &client_id), ("client_secret", &push.installation_key)];

    let res = match get_reqwest_client().post("https://identity.bitwarden.com/connect/token").form(&params).send().await {
        Ok(r) => r,
        Err(e) => err!(format!("Error getting push token from bitwarden server: {e}")),
    };

    let json_pushtoken = match res.json::<AuthPushToken>().await {
        Ok(r) => r,
        Err(e) => err!(format!("Unexpected push token received from bitwarden server: {e}")),
    };

    let mut push_token = PUSH_TOKEN.write().await;
    push_token.valid_until = Instant::now()
        .checked_add(Duration::new((json_pushtoken.expires_in / 2) as u64, 0)) // Token valid for half the specified time
        .unwrap();

    push_token.access_token = json_pushtoken.access_token;

    debug!("Token still valid for {}", push_token.valid_until.saturating_duration_since(Instant::now()).as_secs());
    Ok(push_token.access_token.clone())
}

pub async fn register_push_device(user_uuid: Uuid, device: Device) -> Result<()> {
    let Some(push) = CONFIG.push.as_ref() else {
        return Ok(());
    };
    let auth_push_token = get_auth_push_token().await?;

    //Needed to register a device for push to bitwarden :
    let data = json!({
        "userId": user_uuid,
        "deviceId": device.push_uuid,
        "identifier": device.uuid,
        "type": device.atype,
        "pushToken": device.push_token
    });

    let auth_header = format!("Bearer {}", &auth_push_token);
    let mut url = push.relay_uri.clone();
    url.path_segments_mut().unwrap().push("push");
    url.path_segments_mut().unwrap().push("register");

    get_reqwest_client()
        .post(url)
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .header(AUTHORIZATION, auth_header)
        .json(&data)
        .send()
        .await
        .map_err(Error::internal)?
        .error_for_status()
        .map_err(Error::internal)?;
    Ok(())
}

/// `push_uuid` is the id the device was registered with (`Device::push_uuid`).
pub async fn unregister_push_device(push_uuid: Uuid) -> Result<()> {
    let Some(push) = CONFIG.push.as_ref() else {
        return Ok(());
    };
    let auth_push_token = get_auth_push_token().await?;

    let auth_header = format!("Bearer {}", &auth_push_token);

    let mut url = push.relay_uri.clone();
    url.path_segments_mut().unwrap().push("push");
    url.path_segments_mut().unwrap().push("delete");

    let res = get_reqwest_client().post(url).header(AUTHORIZATION, auth_header).json(&json!({ "id": push_uuid })).send().await;
    if let Err(e) = res.and_then(|r| r.error_for_status()) {
        err!(format!("An error occured during device unregistration: {e}"));
    }
    Ok(())
}

/// Wraps a payload in the relay's `PushSendRequestModel`.
///
/// The relay skips the device named by `identifier`, so the acting device isn't told about its own
/// change. `deviceId` is the id the device was registered with, not the device's own uuid.
fn relay_message(ut: UpdateType, user_uuid: Uuid, acting_device: Option<&Device>, payload: Value) -> Value {
    json!({
        "userId": user_uuid,
        "organizationId": (),
        "deviceId": acting_device.and_then(|d| d.push_uuid),
        "identifier": acting_device.map(|d| d.uuid),
        "type": ut as i32,
        "payload": payload,
        "clientType": (),
        "installationId": (),
    })
}

// The relay hands payloads to the mobile apps verbatim, so every date in them must go through
// `format_date`. Serializing a `DateTime` directly emits up to 9 fractional digits; the Android app
// parses at most 7 and doesn't catch the failure in its push handler, which crashes the app.

fn cipher_payload(cipher: &Cipher) -> Value {
    json!({
        "id": cipher.uuid,
        "userId": cipher.user_uuid,
        "organizationId": cipher.organization_uuid,
        "collectionIds": (),
        "revisionDate": format_date(&cipher.updated_at),
    })
}

fn folder_payload(folder: &Folder) -> Value {
    json!({
        "id": folder.uuid,
        "userId": folder.user_uuid,
        "revisionDate": format_date(&folder.updated_at),
    })
}

fn send_payload(send: &crate::db::Send) -> Value {
    json!({
        "id": send.uuid,
        "userId": send.user_uuid,
        "revisionDate": format_date(&send.revision_date),
    })
}

fn user_payload(user_uuid: Uuid, date: DateTime<Utc>) -> Value {
    json!({
        "userId": user_uuid,
        "date": format_date(&date),
    })
}

fn auth_request_payload(user_uuid: Uuid, auth_request_uuid: Uuid) -> Value {
    json!({
        "userId": user_uuid,
        "id": auth_request_uuid,
    })
}

pub async fn push_cipher_update(ut: UpdateType, cipher: &Cipher, acting_device_uuid: Uuid, conn: &Conn) -> Result<()> {
    // We shouldn't send a push notification on cipher update if the cipher belongs to an organization, this isn't implemented in the upstream server too.
    if cipher.organization_uuid.is_some() {
        return Ok(());
    };
    let Some(user_uuid) = cipher.user_uuid else {
        debug!("Cipher has no uuid");
        return Ok(());
    };

    if Device::check_user_has_push_device(conn, user_uuid).await? {
        let device = Device::find_by_uuid_and_user(conn, acting_device_uuid, user_uuid).await?;
        send_to_push_relay(relay_message(ut, user_uuid, device.as_ref(), cipher_payload(cipher))).await;
    }
    Ok(())
}

pub async fn push_auth_request(user_uuid: Uuid, auth_request_uuid: Uuid, device: &Device, conn: &Conn) -> Result<()> {
    if Device::check_user_has_push_device(conn, user_uuid).await? {
        let payload = auth_request_payload(user_uuid, auth_request_uuid);
        tokio::task::spawn(send_to_push_relay(relay_message(UpdateType::AuthRequest, user_uuid, Some(device), payload)));
    }
    Ok(())
}

pub async fn push_auth_response(user_uuid: Uuid, auth_request_uuid: Uuid, device: &Device, conn: &Conn) -> Result<()> {
    if Device::check_user_has_push_device(conn, user_uuid).await? {
        let payload = auth_request_payload(user_uuid, auth_request_uuid);
        tokio::task::spawn(send_to_push_relay(relay_message(UpdateType::AuthRequestResponse, user_uuid, Some(device), payload)));
    }
    Ok(())
}

pub async fn push_logout(user: &User, acting_device_uuid: Option<Uuid>, reason: Option<LogOutReason>, conn: &Conn) -> Result<()> {
    let device = match acting_device_uuid {
        Some(uuid) => Device::find_by_uuid_and_user(conn, uuid, user.uuid).await?,
        None => None,
    };
    let mut payload = user_payload(user.uuid, Utc::now());
    if let Some(reason) = reason {
        payload["reason"] = json!(reason as i32);
    }
    tokio::task::spawn(send_to_push_relay(relay_message(UpdateType::LogOut, user.uuid, device.as_ref(), payload)));
    Ok(())
}

pub fn push_user_update(ut: UpdateType, user: &User) {
    tokio::task::spawn(send_to_push_relay(relay_message(ut, user.uuid, None, user_payload(user.uuid, Utc::now()))));
}

pub async fn push_folder_update(ut: UpdateType, folder: &Folder, acting_device_uuid: Uuid, conn: &Conn) -> Result<()> {
    if Device::check_user_has_push_device(conn, folder.user_uuid).await? {
        let device = Device::find_by_uuid_and_user(conn, acting_device_uuid, folder.user_uuid).await?;
        tokio::task::spawn(send_to_push_relay(relay_message(ut, folder.user_uuid, device.as_ref(), folder_payload(folder))));
    }
    Ok(())
}

pub async fn push_send_update(ut: UpdateType, send: &crate::db::Send, acting_device_uuid: Uuid, conn: &Conn) -> Result<()> {
    if let Some(user_uuid) = send.user_uuid
        && Device::check_user_has_push_device(conn, user_uuid).await?
    {
        let device = Device::find_by_uuid_and_user(conn, acting_device_uuid, user_uuid).await?;
        tokio::task::spawn(send_to_push_relay(relay_message(ut, user_uuid, device.as_ref(), send_payload(send))));
    }
    Ok(())
}

async fn send_to_push_relay(notification_data: Value) {
    let Some(push) = CONFIG.push.as_ref() else {
        return;
    };

    let auth_push_token = match get_auth_push_token().await {
        Ok(s) => s,
        Err(e) => {
            debug!("Could not get the auth push token: {}", e);
            return;
        }
    };

    let auth_header = format!("Bearer {}", &auth_push_token);

    let mut url = push.relay_uri.clone();
    url.path_segments_mut().unwrap().push("push");
    url.path_segments_mut().unwrap().push("send");

    if let Err(e) = get_reqwest_client()
        .post(url)
        .header(ACCEPT, "application/json")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, &auth_header)
        .json(&notification_data)
        .send()
        .await
        .and_then(|r| r.error_for_status())
    {
        error!("An error occured while sending a send update to the push relay: {}", e);
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{CipherType, SendType};

    /// Nanosecond precision, as `Utc::now()` returns on Linux.
    fn nanos() -> DateTime<Utc> {
        "2026-12-29T08:18:53.502299123Z".parse().unwrap()
    }
    const MICROS: &str = "2026-12-29T08:18:53.502299Z";

    // Regression: the Android app accepts at most 7 fractional digits and crashes on more.
    #[test]
    fn payload_dates_are_parseable_by_android() {
        let mut cipher = Cipher::new(CipherType::Login, "2.n|m".into());
        cipher.updated_at = nanos();
        assert_eq!(cipher_payload(&cipher)["revisionDate"], MICROS);

        let mut folder = Folder::new(Uuid::new_v4(), "2.n|m".into());
        folder.updated_at = nanos();
        assert_eq!(folder_payload(&folder)["revisionDate"], MICROS);

        let mut send = crate::db::Send::new(SendType::Text, "2.n|m".into(), json!({}), "2.k|m".into(), nanos());
        send.revision_date = nanos();
        assert_eq!(send_payload(&send)["revisionDate"], MICROS);

        assert_eq!(user_payload(Uuid::new_v4(), nanos())["date"], MICROS);
    }

    #[test]
    fn relay_message_identifies_the_acting_device() {
        let user = Uuid::new_v4();
        let mut device = Device::new(Uuid::new_v4(), user, "pixel".into(), 0);
        device.push_uuid = Some(Uuid::new_v4());

        let msg = relay_message(UpdateType::SyncCipherCreate, user, Some(&device), json!({}));
        assert_eq!(msg["identifier"], json!(device.uuid), "the relay excludes the acting device by its own uuid");
        assert_eq!(msg["deviceId"], json!(device.push_uuid), "deviceId is the registration id");
        assert_eq!(msg["type"], 1);

        let msg = relay_message(UpdateType::SyncVault, user, None, json!({}));
        assert!(msg["identifier"].is_null() && msg["deviceId"].is_null());
    }
}
