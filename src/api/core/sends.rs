use std::io::ErrorKind;

use axol::http::{header::CONTENT_DISPOSITION, typed_headers::ContentType};
use axol::{Multipart, prelude::*};
use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use serde_with::serde_as;
use uuid::Uuid;

use crate::{
    CONFIG,
    api::{Result, UpdateType, ws_users},
    auth::{ClientIp, Headers, SendAccessHeaders},
    db::{Attachment, Conn, DB, OrgPolicyType, OrganizationPolicy, Send, SendType},
    util::{AutoTxn, replace_file},
};

const SEND_INACCESSIBLE_MSG: &str = "Send does not exist or is no longer available";

// The max file size allowed by Bitwarden clients and add an extra 5% to avoid issues
pub(super) const SIZE_525_MB: u64 = 550_502_400;

pub fn route(router: Router) -> Router {
    router
        .get("/sends", get_sends)
        .get("/sends/:uuid", get_send)
        .post("/sends", post_send)
        .post("/sends/file", post_send_file)
        .post("/sends/file/v2", post_send_file_v2)
        .post("/sends/:uuid/file/:file_id", post_send_file_v2_data)
        .post("/sends/access", post_access_with_token)
        .post("/sends/access/file/:file_id", post_access_file_with_token)
        .post("/sends/access/:access_id", post_access)
        .post("/sends/:uuid/access/file/:file_id", post_access_file)
        .get("/sends/:uuid/:file_id", download_send)
        .put("/sends/:uuid", put_send)
        .delete("/sends/:uuid", delete_send)
        .put("/sends/:uuid/remove-password", put_remove_password)
}

#[serde_as]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendData {
    // Only sent by the account key-rotation flow, to match the send being re-keyed.
    #[serde(default)]
    pub id: Option<Uuid>,
    r#type: SendType,
    key: String,
    password: Option<String>,
    #[serde_as(as = "serde_with::PickFirst<(_, Option<serde_with::DisplayFromStr>)>")]
    #[serde(default)]
    max_access_count: Option<i32>,
    expiration_date: Option<DateTime<Utc>>,
    deletion_date: DateTime<Utc>,
    disabled: bool,
    hide_email: Option<bool>,
    // Comma-separated recipient list for an email-restricted Send. Not supported here (see
    // `reject_email_restricted`), but it must be captured rather than ignored so the request
    // can be rejected instead of creating an unrestricted Send.
    emails: Option<String>,

    // Data field
    name: String,
    notes: Option<String>,
    text: Option<Value>,
    file: Option<Value>,
    #[serde_as(as = "serde_with::PickFirst<(_, Option<serde_with::DisplayFromStr>)>")]
    #[serde(default)]
    file_length: Option<i32>,
}

/// Enforces the `Disable Send` policy. A non-owner/admin user belonging to
/// an org with this policy enabled isn't allowed to create new Sends or
/// modify existing ones, but is allowed to delete them.
///
/// Ref: https://bitwarden.com/help/article/policies/#disable-send
///
/// There is also a Vaultwarden-specific `sends_allowed` config setting that
/// controls this policy globally.
async fn enforce_disable_send_policy(headers: &Headers, conn: &Conn) -> Result<()> {
    let user_uuid = headers.user.uuid;
    if !CONFIG.settings.sends_allowed || OrganizationPolicy::is_applicable_to_user(conn, user_uuid, OrgPolicyType::DisableSend, None).await? {
        err!("Due to an Enterprise Policy, you are only able to delete an existing Send.")
    }
    Ok(())
}

/// Enforces the `DisableHideEmail` option of the `Send Options` policy.
/// A non-owner/admin user belonging to an org with this option enabled isn't
/// allowed to hide their email address from the recipient of a Bitwarden Send,
/// but is allowed to remove this option from an existing Send.
///
/// Ref: https://bitwarden.com/help/article/policies/#send-options
async fn enforce_disable_hide_email_policy(data: &SendData, headers: &Headers, conn: &Conn) -> Result<()> {
    let user_uuid = headers.user.uuid;
    let hide_email = data.hide_email.unwrap_or(false);
    if hide_email && OrganizationPolicy::is_hide_email_disabled(conn, user_uuid).await? {
        err!(
            "Due to an Enterprise Policy, you are not allowed to hide your email address \
              from recipients when creating or editing a Send."
        )
    }
    Ok(())
}

/// Rejects Sends restricted to a list of recipient emails.
///
/// Bitwarden gates access to such a Send behind an emailed OTP; we have no storage or
/// verification flow for it. Accepting the request and dropping the field would hand the user
/// a Send they believe is restricted but that anyone with the link can open, so refuse instead.
/// Bitwarden treats a blank `emails` as "no restriction" (`SendRequestModel.cs`), so only a
/// non-blank list is an error.
fn reject_email_restricted(data: &SendData) -> Result<()> {
    if data.emails.as_deref().is_some_and(|emails| !emails.trim().is_empty()) {
        err!("Sends with email verification are not supported");
    }
    Ok(())
}

fn create_send(data: SendData, user_uuid: Uuid) -> Result<Send> {
    reject_email_restricted(&data)?;

    let data_val = if data.r#type == SendType::Text {
        data.text
    } else if data.r#type == SendType::File {
        data.file
    } else {
        err!("Invalid Send type")
    };

    let data_str = if let Some(mut d) = data_val {
        d.as_object_mut().and_then(|o| o.remove("response"));
        serde_json::to_value(&d).ise()?
    } else {
        err!("Send data not provided");
    };

    if data.deletion_date > Utc::now() + Duration::days(31) {
        err!(
            "You cannot have a Send with a deletion date that far into the future. Adjust the Deletion Date to a value less than 31 days from now and try again."
        );
    }

    let mut send = Send::new(data.r#type, data.name, data_str, data.key, data.deletion_date);
    send.user_uuid = Some(user_uuid);
    send.notes = data.notes;
    send.max_access_count = data.max_access_count;
    send.expiration_date = data.expiration_date;
    send.disabled = data.disabled;
    send.hide_email = data.hide_email;
    send.atype = data.r#type;

    send.set_password(data.password.as_deref());

    Ok(send)
}

/// Send files may take what is left of the owner's quota for attachments.
async fn check_send_file_size(conn: &Conn, user_uuid: Uuid, size: u64) -> Result<()> {
    if size > SIZE_525_MB {
        err!("Max file size is 525 MB.")
    }
    match CONFIG.settings.user_attachment_limit {
        Some(0) => err!("File uploads are disabled"),
        Some(limit_kb) => {
            let left = (limit_kb * 1024) - Attachment::size_count_by_user(conn, user_uuid).await?.0;
            if left <= 0 {
                err!("Attachment storage limit reached! Delete some attachments to free up space")
            }
            if size > left as u64 {
                err!("Attachment storage limit exceeded with this file");
            }
        }
        None => {}
    }
    Ok(())
}

async fn get_sends(headers: Headers) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;
    let sends = Send::find_by_user(&conn, headers.user.uuid).await?;
    let sends_json: Vec<Value> = sends.iter().map(|s| s.to_json()).collect();

    Ok(Json(json!({
      "data": sends_json,
      "object": "list",
      "continuationToken": null
    })))
}

async fn get_send(Path(uuid): Path<Uuid>, headers: Headers) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;
    let send = match Send::get_for_user(&conn, uuid, headers.user.uuid).await? {
        Some(send) => send,
        None => err!("Send not found"),
    };

    Ok(Json(send.to_json()))
}

async fn post_send(headers: Headers, data: Json<SendData>) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;

    enforce_disable_send_policy(&headers, &conn).await?;

    let data: SendData = data.0;
    enforce_disable_hide_email_policy(&data, &headers, &conn).await?;

    if data.r#type == SendType::File {
        err!("File sends should use /api/sends/file")
    }

    let mut send = create_send(data, headers.user.uuid)?;
    OrganizationPolicy::check_send_controls(&conn, headers.user.uuid, &send).await?;
    send.save(&conn).await?;
    ws_users().send_send_update(UpdateType::SyncSendCreate, &send, &[send.user_uuid.unwrap()], headers.device.uuid, &conn).await?;

    Ok(Json(send.to_json()))
}

pub struct UploadData {
    model: SendData,
    data: Bytes,
}

impl UploadData {
    pub async fn read(mut multipart: Multipart) -> Result<Self> {
        let mut model = None::<SendData>;
        let mut data = None::<Bytes>;
        while let Some(field) = multipart.next_field().await? {
            match field.name() {
                Some("model") => {
                    if model.is_some() {
                        return Err(Error::bad_request("duplicated multipart field"));
                    }
                    let raw: SendData =
                        serde_json::from_slice(&field.bytes().await.ise()?[..]).map_err(|e| Error::bad_request(format!("invalid model: {e}")))?;
                    model = Some(raw);
                }
                Some("data") => {
                    if data.is_some() {
                        return Err(Error::bad_request("duplicated multipart field"));
                    }
                    data = Some(field.bytes().await?);
                }
                _ => return Err(Error::bad_request("unknown multipart field")),
            }
        }
        if let (Some(model), Some(data)) = (model, data) {
            Ok(Self {
                model,
                data,
            })
        } else {
            Err(Error::bad_request("missing fields"))
        }
    }
}

pub struct UploadDataV2 {
    data: Bytes,
}

impl UploadDataV2 {
    pub async fn read(mut multipart: Multipart) -> Result<Self> {
        let mut data = None::<Bytes>;
        while let Some(field) = multipart.next_field().await? {
            match field.name() {
                Some("data") => {
                    if data.is_some() {
                        return Err(Error::bad_request("duplicated multipart field"));
                    }
                    data = Some(field.bytes().await?);
                }
                _ => return Err(Error::bad_request("unknown multipart field")),
            }
        }
        if let Some(data) = data {
            Ok(Self {
                data,
            })
        } else {
            Err(Error::bad_request("missing fields"))
        }
    }
}

// @deprecated Mar 25 2021: This method has been deprecated in favor of direct uploads (v2).
// This method still exists to support older clients, probably need to remove it sometime.
// Upstream: https://github.com/bitwarden/server/blob/d0c793c95181dfb1b447eb450f85ba0bfd7ef643/src/Api/Controllers/SendsController.cs#L164-L167
async fn post_send_file(conn: AutoTxn, headers: Headers, data: Multipart) -> Result<Json<Value>> {
    enforce_disable_send_policy(&headers, &conn).await?;

    let UploadData {
        model,
        data,
    } = UploadData::read(data).await?;

    enforce_disable_hide_email_policy(&model, &headers, &conn).await?;

    let mut send = create_send(model, headers.user.uuid)?;
    OrganizationPolicy::check_send_controls(&conn, headers.user.uuid, &send).await?;
    if send.atype != SendType::File {
        err!("Send content is not a file");
    }

    let size = data.len();
    check_send_file_size(&conn, headers.user.uuid, size as u64).await?;

    let file_id = Uuid::new_v4();
    let folder_path = tokio::fs::canonicalize(CONFIG.folders.sends()).await?.join(send.uuid.to_string());
    let file_path = folder_path.join(file_id.to_string());
    tokio::fs::create_dir_all(&folder_path).await?;

    replace_file(&file_path, &data).await?;

    if let Some(o) = send.data.as_object_mut() {
        o.insert(String::from("id"), Value::String(file_id.to_string()));
        o.insert(String::from("size"), Value::Number(size.into()));
        o.insert(String::from("sizeName"), Value::String(crate::util::get_display_size(size as i64)));
    }

    send.save(&conn).await?;
    let conn = conn.commit().await?;
    ws_users().send_send_update(UpdateType::SyncSendCreate, &send, &[headers.user.uuid], headers.device.uuid, &conn).await?;

    Ok(Json(send.to_json()))
}

// Upstream: https://github.com/bitwarden/server/blob/d0c793c95181dfb1b447eb450f85ba0bfd7ef643/src/Api/Controllers/SendsController.cs#L190
async fn post_send_file_v2(headers: Headers, data: Json<SendData>) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;
    enforce_disable_send_policy(&headers, &conn).await?;

    let data = data.0;

    if data.r#type != SendType::File {
        err!("Send content is not a file");
    }

    enforce_disable_hide_email_policy(&data, &headers, &conn).await?;

    let Some(file_length) = data.file_length else {
        err!("Invalid send content", "The file length is missing")
    };
    let Ok(size) = u64::try_from(file_length) else {
        err!("Send size can't be negative")
    };
    check_send_file_size(&conn, headers.user.uuid, size).await?;

    let mut send = create_send(data, headers.user.uuid)?;
    OrganizationPolicy::check_send_controls(&conn, headers.user.uuid, &send).await?;

    let file_id = Uuid::new_v4();

    if let Some(o) = send.data.as_object_mut() {
        o.insert(String::from("id"), Value::String(file_id.to_string()));
        o.insert(String::from("size"), Value::Number(file_length.into()));
        o.insert(String::from("sizeName"), Value::String(crate::util::get_display_size(file_length.into())));
    }
    send.save(&conn).await?;

    Ok(Json(json!({
        "fileUploadType": 0, // 0 == Direct | 1 == Azure
        "object": "send-fileUpload",
        "url": format!("/sends/{}/file/{}", send.uuid, file_id),
        "sendResponse": send.to_json()
    })))
}

#[derive(Deserialize)]
struct SendFilePath {
    uuid: Uuid,
    file_id: Uuid,
}

// https://github.com/bitwarden/server/blob/d0c793c95181dfb1b447eb450f85ba0bfd7ef643/src/Api/Controllers/SendsController.cs#L243
async fn post_send_file_v2_data(conn: AutoTxn, Path(path): Path<SendFilePath>, headers: Headers, data: Multipart) -> Result<()> {
    enforce_disable_send_policy(&headers, &conn).await?;

    let data = UploadDataV2::read(data).await?;

    let Some(mut send) = Send::get_for_user(&conn, path.uuid, headers.user.uuid).await? else {
        err!("Send not found. Unable to save the file.");
    };

    // Only the file that was announced for this Send, whose size was checked
    if !send.has_file(path.file_id) {
        err!("Send file does not match the file of the Send");
    }
    if send.data["size"].as_u64() != Some(data.data.len() as u64) {
        err!("Send file size does not match", format!("Expected {}, got {}", send.data["size"], data.data.len()));
    }

    let folder_path = tokio::fs::canonicalize(CONFIG.folders.sends()).await?.join(path.uuid.to_string());
    let file_path = folder_path.join(path.file_id.to_string());
    tokio::fs::create_dir_all(&folder_path).await?;

    replace_file(&file_path, &data.data).await?;

    send.save(&conn).await?;

    let conn = conn.commit().await?;
    ws_users().send_send_update(UpdateType::SyncSendCreate, &send, &[send.user_uuid.unwrap()], headers.device.uuid, &conn).await?;

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendAccessData {
    pub password: Option<String>,
}

/// The Send for a visitor, as long as its limits still allow access.
async fn get_accessible_send(uuid: Uuid, conn: &Conn) -> Result<Send> {
    match Send::get(conn, uuid).await? {
        Some(send) if send.is_accessible() => Ok(send),
        _ => err_code!(SEND_INACCESSIBLE_MSG, StatusCode::NotFound),
    }
}

fn check_send_password(send: &Send, password: Option<&str>, ip: &ClientIp) -> Result<()> {
    if send.password_hash.is_some() {
        if password.is_some() {
            crate::ratelimit::check_limit_login(&ip.ip)?;
        }
        match password {
            Some(p) if send.check_password(p) => { /* Nothing to do here */ }
            Some(_) => err!("Invalid password", format!("IP: {}.", ip.ip)),
            None => err_code!("Password not provided", format!("IP: {}.", ip.ip), StatusCode::Unauthorized),
        }
    }
    Ok(())
}

/// Counts one more visit. Checks the limit again, as somebody else may have just used up the last one.
async fn register_access(send: &Send, conn: &Conn) -> Result<Send> {
    match Send::register_access(conn, send.uuid).await? {
        Some(send) => Ok(send),
        None => err_code!(SEND_INACCESSIBLE_MSG, StatusCode::NotFound),
    }
}

async fn access_send(mut send: Send, conn: &Conn) -> Result<Json<Value>> {
    // Files are incremented during the download
    if send.atype == SendType::Text {
        send = register_access(&send, conn).await?;
        ws_users().send_send_update(UpdateType::SyncSendUpdate, &send, &[send.user_uuid.unwrap()], Uuid::default(), conn).await?;
    }

    Ok(Json(send.to_json_access(conn).await?))
}

async fn access_send_file(send: Send, file_id: Uuid, conn: &Conn) -> Result<Json<Value>> {
    if !send.has_file(file_id) {
        err_code!(SEND_INACCESSIBLE_MSG, StatusCode::NotFound)
    }
    let send = register_access(&send, conn).await?;

    ws_users().send_send_update(UpdateType::SyncSendUpdate, &send, &[send.user_uuid.unwrap()], Uuid::default(), conn).await?;

    let token_claims = crate::auth::generate_send_claims(send.uuid, file_id);
    let token = crate::auth::encode_jwt(&token_claims);
    let mut url = CONFIG.settings.public.clone();
    url.path_segments_mut().unwrap().push("api");
    url.path_segments_mut().unwrap().push("sends");
    url.path_segments_mut().unwrap().push(&send.uuid.to_string());
    url.path_segments_mut().unwrap().push(&file_id.to_string());
    url.query_pairs_mut().append_pair("t", &token);
    Ok(Json(json!({
        "object": "send-fileDownload",
        "id": file_id,
        "url": url,
    })))
}

async fn post_access(Path(access_id): Path<String>, ip: ClientIp, data: Json<SendAccessData>) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;
    let send = get_accessible_send(Send::decode_access_id(&access_id)?, &conn).await?;
    check_send_password(&send, data.password.as_deref(), &ip)?;
    access_send(send, &conn).await
}

/// Newer clients exchange the Send's password for a token first, see the `send_access` grant.
async fn post_access_with_token(headers: SendAccessHeaders) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;
    access_send(get_accessible_send(headers.send_uuid, &conn).await?, &conn).await
}

#[derive(Deserialize)]
struct DownloadSendQuery {
    t: String,
}

async fn post_access_file(Path(path): Path<SendFilePath>, ip: ClientIp, data: Json<SendAccessData>) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;
    let send = get_accessible_send(path.uuid, &conn).await?;
    check_send_password(&send, data.password.as_deref(), &ip)?;
    access_send_file(send, path.file_id, &conn).await
}

async fn post_access_file_with_token(Path(file_id): Path<Uuid>, headers: SendAccessHeaders) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;
    access_send_file(get_accessible_send(headers.send_uuid, &conn).await?, file_id, &conn).await
}

async fn download_send(Path(path): Path<SendFilePath>, Query(t): Query<DownloadSendQuery>) -> Result<Response> {
    let Ok(claims) = crate::auth::decode_send(&t.t) else {
        return Err(Error::NotFound);
    };

    if claims.sub != format!("{}/{}", path.uuid, path.file_id) {
        return Err(Error::NotFound);
    }
    let conn = DB.get().await.ise()?;
    let Some(_) = Send::get(&conn, path.uuid).await? else {
        return Err(Error::NotFound);
    };

    let path = CONFIG.folders.sends().join(path.uuid.to_string()).join(path.file_id.to_string());
    match tokio::fs::read(&path).await {
        Ok(raw) => ([(CONTENT_DISPOSITION, "attachment")], Typed(ContentType::from(mime::APPLICATION_OCTET_STREAM)), raw).into_response(),
        Err(e) if e.kind() == ErrorKind::NotFound => Err(Error::NotFound),
        Err(e) => Err(Error::from(e)),
    }
}

async fn put_send(Path(uuid): Path<Uuid>, headers: Headers, data: Json<SendData>) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;
    enforce_disable_send_policy(&headers, &conn).await?;

    let data: SendData = data.0;
    enforce_disable_hide_email_policy(&data, &headers, &conn).await?;
    reject_email_restricted(&data)?;

    let mut send = match Send::get_for_user(&conn, uuid, headers.user.uuid).await? {
        Some(s) => s,
        None => err!("Send not found"),
    };

    if send.atype != data.r#type {
        err!("Sends can't change type")
    }

    // When updating a file Send, we receive nulls in the File field, as it's immutable,
    // so we only need to update the data field in the Text case
    if data.r#type == SendType::Text {
        let data_str = if let Some(mut d) = data.text {
            d.as_object_mut().and_then(|d| d.remove("Response"));
            d
        } else {
            err!("Send data not provided");
        };
        send.data = data_str;
    }

    if data.deletion_date > Utc::now() + Duration::days(31) {
        err!(
            "You cannot have a Send with a deletion date that far into the future. Adjust the Deletion Date to a value less than 31 days from now and try again."
        );
    }
    send.name = data.name;
    send.akey = data.key;
    send.deletion_date = data.deletion_date;
    send.notes = data.notes;
    send.max_access_count = data.max_access_count;
    send.expiration_date = data.expiration_date;
    send.hide_email = data.hide_email;
    send.disabled = data.disabled;

    // Only change the value if it's present
    if let Some(password) = data.password {
        send.set_password(Some(&password));
    }

    OrganizationPolicy::check_send_controls(&conn, headers.user.uuid, &send).await?;
    send.save(&conn).await?;
    ws_users().send_send_update(UpdateType::SyncSendUpdate, &send, &[send.user_uuid.unwrap()], headers.device.uuid, &conn).await?;

    Ok(Json(send.to_json()))
}

/// Re-key an existing send during account key rotation: the send's wrapped key (`akey`) is
/// re-encrypted under the new user key, and the (re-encrypted) encrypted fields are refreshed.
/// Unlike a normal update this leaves dates, access counts, and the disabled flag untouched.
pub fn apply_send_rotation(send: &mut Send, data: SendData) -> Result<()> {
    if send.atype != data.r#type {
        err!("Sends can't change type")
    }
    // The file blob is immutable, so only Text sends carry updated data.
    if data.r#type == SendType::Text
        && let Some(mut d) = data.text
    {
        d.as_object_mut().and_then(|d| d.remove("Response"));
        send.data = d;
    }
    send.name = data.name;
    send.akey = data.key;
    send.notes = data.notes;
    Ok(())
}

async fn delete_send(Path(uuid): Path<Uuid>, headers: Headers) -> Result<()> {
    let mut conn = DB.get().await.ise()?;

    let send = match Send::get_for_user(&conn, uuid, headers.user.uuid).await? {
        Some(s) => s,
        None => err!("Send not found"),
    };

    send.delete(&mut conn).await?;
    ws_users().send_send_update(UpdateType::SyncSendDelete, &send, &[send.user_uuid.unwrap()], headers.device.uuid, &conn).await?;

    Ok(())
}

async fn put_remove_password(Path(uuid): Path<Uuid>, headers: Headers) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;

    enforce_disable_send_policy(&headers, &conn).await?;

    let mut send = match Send::get_for_user(&conn, uuid, headers.user.uuid).await? {
        Some(s) => s,
        None => err!("Send not found"),
    };

    send.set_password(None);
    OrganizationPolicy::check_send_controls(&conn, headers.user.uuid, &send).await?;
    send.save(&conn).await?;
    ws_users().send_send_update(UpdateType::SyncSendUpdate, &send, &[send.user_uuid.unwrap()], headers.device.uuid, &conn).await?;

    Ok(Json(send.to_json()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::test_harness::TestClient;

    #[tokio::test]
    async fn create_list_get_update_delete_text_send() {
        let client = TestClient::register_and_login().await;

        let created = client.create_text_send("2.mysend|mac").await;
        assert_eq!(created["object"], "send");
        assert_eq!(created["name"], "2.mysend|mac");
        assert_eq!(created["authType"], 2, "a passwordless send reports authType None (2): {}", created);
        let id = created["id"].as_str().expect("send id").to_string();

        // List.
        let list = client.get("/api/sends").await;
        list.assert_ok();
        let data = list.json();
        assert_eq!(data["object"], "list");
        let ids: Vec<&str> = data["data"].as_array().unwrap().iter().filter_map(|s| s["id"].as_str()).collect();
        assert!(ids.contains(&id.as_str()), "created send not in list: {}", list.body);

        // Get.
        let got = client.get(&format!("/api/sends/{id}")).await;
        got.assert_ok();
        assert_eq!(got.json()["id"], id);

        // Update (rename).
        let deletion = (chrono::Utc::now() + chrono::Duration::days(5)).to_rfc3339();
        let update = json!({
            "type": 0,
            "key": "2.sendkey|mac",
            "name": "2.renamed|mac",
            "text": { "text": "2.secret|mac", "hidden": false },
            "deletionDate": deletion,
            "disabled": false,
        });
        let updated = client.put(&format!("/api/sends/{id}"), update).await;
        updated.assert_ok();
        assert_eq!(updated.json()["name"], "2.renamed|mac");

        // Delete.
        client.delete(&format!("/api/sends/{id}")).await.assert_ok();
        let after = client.get(&format!("/api/sends/{id}")).await;
        assert!(after.status >= 400, "expected deleted send to be gone, got {}: {}", after.status, after.body);
    }

    #[tokio::test]
    async fn send_can_be_accessed_anonymously() {
        let owner = TestClient::register_and_login().await;
        let created = owner.create_text_send("2.public|mac").await;
        let access_id = created["accessId"].as_str().expect("accessId").to_string();

        // An unauthenticated client can access it by accessId.
        let anon = TestClient::new().await;
        let resp = anon.post(&format!("/api/sends/access/{access_id}"), json!({ "password": null })).await;
        resp.assert_ok();
        assert_eq!(resp.json()["object"], "send-access");
        assert_eq!(resp.json()["authType"], 2);
    }

    #[tokio::test]
    async fn remove_password_from_send() {
        let client = TestClient::register_and_login().await;
        let id = client.create_text_send("2.pw|mac").await["id"].as_str().unwrap().to_string();

        let resp = client.put(&format!("/api/sends/{id}/remove-password"), json!({})).await;
        resp.assert_ok();
    }

    #[tokio::test]
    async fn sends_are_isolated_per_user() {
        let alice = TestClient::register_and_login().await;
        let bob = TestClient::register_and_login().await;
        let id = alice.create_text_send("2.alice|mac").await["id"].as_str().unwrap().to_string();

        let cross = bob.get(&format!("/api/sends/{id}")).await;
        assert!(cross.status >= 400, "user should not see another user's send, got {}: {}", cross.status, cross.body);
    }

    // Email-restricted sends are not supported. The request must be refused outright rather
    // than accepted with the restriction dropped, which would leave the send open to anyone
    // holding the link while the client shows it as restricted.
    #[tokio::test]
    async fn email_restricted_send_is_rejected() {
        let client = TestClient::register_and_login().await;
        let deletion = (chrono::Utc::now() + chrono::Duration::days(7)).to_rfc3339();
        let body = |emails: serde_json::Value| {
            json!({
                "type": 0,
                "key": "2.sendkey|mac",
                "name": "2.restricted|mac",
                "text": { "text": "2.secret|mac", "hidden": false },
                "deletionDate": deletion,
                "disabled": false,
                "emails": emails,
            })
        };

        let resp = client.post("/api/sends", body(json!("someone@example.com,other@example.com"))).await;
        assert!(resp.status >= 400, "email-restricted send should be refused, got {}: {}", resp.status, resp.body);

        // A blank list means "no restriction" to Bitwarden, so it must still create.
        let created = client.post("/api/sends", body(json!(""))).await;
        created.assert_ok();

        // Updating an existing send into an email-restricted one is refused too.
        let id = created.json()["id"].as_str().expect("send id").to_string();
        let updated = client.put(&format!("/api/sends/{id}"), body(json!("someone@example.com"))).await;
        assert!(updated.status >= 400, "update to email-restricted send should be refused, got {}: {}", updated.status, updated.body);
    }

    #[tokio::test]
    async fn sends_require_auth() {
        let client = TestClient::new().await;
        client.get("/api/sends").await.assert_status(401);
    }

    #[tokio::test]
    async fn legacy_file_send_upload() {
        let owner = TestClient::register_and_login().await;
        let contents = "legacy-send-file-bytes";
        let deletion = (chrono::Utc::now() + chrono::Duration::days(7)).to_rfc3339();

        // The legacy endpoint takes the model and the bytes in one multipart POST.
        let model = json!({
            "type": 1, // File
            "key": "2.sendkey|mac",
            "name": "2.legacyfile|mac",
            "file": { "fileName": "2.secret.txt|mac" },
            "fileLength": contents.len(),
            "deletionDate": deletion,
            "disabled": false,
        })
        .to_string();

        let resp = owner.post_multipart("/api/sends/file", &[("model", None, model.as_bytes()), ("data", Some("2.secret.txt|mac"), contents.as_bytes())]).await;
        resp.assert_ok();
        let created = resp.json();
        assert_eq!(created["type"], 1);
        let id = created["id"].as_str().expect("send id").to_string();

        // It's listed.
        let list = owner.get("/api/sends").await;
        let ids: Vec<String> = list.json()["data"].as_array().unwrap().iter().filter_map(|s| s["id"].as_str().map(String::from)).collect();
        assert!(ids.contains(&id), "legacy file send not listed: {}", list.body);

        // The stored file carries its id under "id" (regression guard: it was once "od"),
        // so a recipient can resolve and download it anonymously.
        let file_id = created["file"]["id"].as_str().expect("file id under \"id\"").to_string();
        let anon = TestClient::new().await;
        let file_access = anon.post(&format!("/api/sends/{id}/access/file/{file_id}"), json!({ "password": null })).await;
        file_access.assert_ok();
        let dl_url = file_access.json()["url"].as_str().expect("download url").to_string();
        let rel = &dl_url[dl_url.find("/api/").expect("api path in download url")..];
        let download = anon.get(rel).await;
        download.assert_ok();
        assert_eq!(download.body, contents, "downloaded bytes should match what was uploaded");
    }

    #[tokio::test]
    async fn file_send_v2_upload_access_download() {
        let owner = TestClient::register_and_login().await;
        let contents = "encrypted-send-file-bytes";
        let deletion = (chrono::Utc::now() + chrono::Duration::days(7)).to_rfc3339();

        // 1. Reserve the file send (v2 handshake) and get the upload URL.
        let create = owner
            .post(
                "/api/sends/file/v2",
                json!({
                    "type": 1, // File
                    "key": "2.sendkey|mac",
                    "name": "2.filesend|mac",
                    "file": { "fileName": "2.secret.txt|mac" },
                    "fileLength": contents.len(),
                    "deletionDate": deletion,
                    "disabled": false,
                }),
            )
            .await;
        create.assert_ok();
        let cj = create.json();
        assert_eq!(cj["object"], "send-fileUpload");
        let upload_path = cj["url"].as_str().expect("upload url").to_string(); // /sends/{uuid}/file/{file_id}
        let send_id = cj["sendResponse"]["id"].as_str().unwrap().to_string();
        let access_id = cj["sendResponse"]["accessId"].as_str().expect("accessId").to_string();
        let file_id = upload_path.rsplit('/').next().unwrap().to_string();

        // 2. Upload the bytes to the returned URL (server routes are under /api).
        owner.post_multipart(&format!("/api{upload_path}"), &[("data", Some("2.secret.txt|mac"), contents.as_bytes())]).await.assert_ok();

        // 3. Anonymous access to the send metadata by accessId.
        let anon = TestClient::new().await;
        let access = anon.post(&format!("/api/sends/access/{access_id}"), json!({ "password": null })).await;
        access.assert_ok();
        assert_eq!(access.json()["type"], 1, "should be a file send: {}", access.body);

        // 4. Request a download token for the file, then download it.
        let file_access = anon.post(&format!("/api/sends/{send_id}/access/file/{file_id}"), json!({ "password": null })).await;
        file_access.assert_ok();
        let dl_url = file_access.json()["url"].as_str().expect("download url").to_string();
        // The URL is absolute (built from the public config); take the path+query and
        // fetch it against the test server (same host) so the JWT `t` token is preserved.
        let rel = &dl_url[dl_url.find("/api/").expect("api path in download url")..];
        let download = anon.get(rel).await;
        download.assert_ok();
        assert_eq!(download.body, contents, "downloaded bytes should match what was uploaded");
    }

    async fn send_token(client: &TestClient, access_id: &str, password: Option<&str>) -> crate::test_harness::TestResponse {
        let mut form = vec![("grant_type", "send_access"), ("client_id", "send"), ("scope", "api.send.access"), ("send_id", access_id)];
        if let Some(password) = password {
            form.push(("password_hash_b64", password));
        }
        client.post_form("/identity/connect/token", &form).await
    }

    // The 2026.11 clients open a Send with a token from the identity server.
    #[tokio::test]
    async fn send_access_token_opens_the_send() {
        let owner = TestClient::register_and_login().await;
        let send = owner.create_text_send("2.tokensend|mac").await;
        let (id, access_id) = (send["id"].as_str().unwrap(), send["accessId"].as_str().unwrap());
        let mut anon = TestClient::new().await;

        anon.post("/api/sends/access", json!(null)).await.assert_status(401);

        let token = send_token(&anon, access_id, None).await;
        token.assert_ok();
        assert_eq!(token.json()["token_type"], "Bearer");
        assert_eq!(token.json()["expires_in"], 120);
        anon.token = Some(token.json()["access_token"].as_str().unwrap().to_string());

        let access = anon.post("/api/sends/access", json!(null)).await;
        access.assert_ok();
        assert_eq!(access.json()["name"], "2.tokensend|mac");
        assert_eq!(owner.get(&format!("/api/sends/{id}")).await.json()["accessCount"], 1);
        // It is no login token.
        anon.get("/api/sync").await.assert_status(401);

        // A disabled Send can't be opened, not even with a token from before.
        let mut update = send.clone();
        update["disabled"] = json!(true);
        owner.put(&format!("/api/sends/{id}"), update).await.assert_ok();
        anon.post("/api/sends/access", json!(null)).await.assert_status(404);
        let refused = send_token(&anon, access_id, None).await;
        refused.assert_status(400);
        assert_eq!(refused.json()["send_access_error_type"], "send_id_invalid");
    }

    #[tokio::test]
    async fn send_access_token_checks_the_password() {
        let owner = TestClient::register_and_login().await;
        let mut body = owner.create_text_send("2.protected|mac").await;
        body["password"] = json!("password-hash");
        let send = owner.post("/api/sends", body).await;
        send.assert_ok();
        let access_id = send.json()["accessId"].as_str().unwrap().to_string();
        let anon = TestClient::new().await;

        for (id, password, error, error_type) in [
            (access_id.as_str(), None, "invalid_request", "password_hash_b64_required"),
            (access_id.as_str(), Some("wrong"), "invalid_grant", "password_hash_b64_invalid"),
            ("AAAAAAAAAAAAAAAAAAAAAA", None, "invalid_grant", "send_id_invalid"),
            ("not-an-id!", None, "invalid_grant", "send_id_invalid"),
            ("", None, "invalid_request", "send_id_required"),
        ] {
            let resp = send_token(&anon, id, password).await;
            resp.assert_status(400);
            assert_eq!(resp.json()["error"], error, "{id} {password:?}: {}", resp.body);
            assert_eq!(resp.json()["send_access_error_type"], error_type, "{id} {password:?}: {}", resp.body);
        }
        send_token(&anon, &access_id, Some("password-hash")).await.assert_ok();
    }

    #[tokio::test]
    async fn send_access_token_downloads_the_file() {
        let owner = TestClient::register_and_login().await;
        let create = owner
            .post(
                "/api/sends/file/v2",
                json!({
                    "type": 1, "key": "2.k|mac", "name": "2.f|mac", "file": { "fileName": "2.a.txt|mac" }, "fileLength": 5,
                    "deletionDate": (chrono::Utc::now() + chrono::Duration::days(7)).to_rfc3339(), "disabled": false,
                }),
            )
            .await;
        create.assert_ok();
        let upload_path = create.json()["url"].as_str().unwrap().to_string();
        owner.post_multipart(&format!("/api{upload_path}"), &[("data", Some("2.a.txt|mac"), b"hello")]).await.assert_ok();
        let file_id = upload_path.rsplit('/').next().unwrap();

        let mut anon = TestClient::new().await;
        let token = send_token(&anon, create.json()["sendResponse"]["accessId"].as_str().unwrap(), None).await;
        anon.token = Some(token.json()["access_token"].as_str().unwrap().to_string());
        let file = anon.post(&format!("/api/sends/access/file/{file_id}"), json!(null)).await;
        file.assert_ok();
        let url = file.json()["url"].as_str().unwrap().to_string();
        assert_eq!(anon.get(&url[url.find("/api/").unwrap()..]).await.body, "hello");

        // The download token only downloads.
        let download_token = url.split("t=").nth(1).unwrap().to_string();
        anon.token = Some(download_token);
        anon.post("/api/sends/access", json!(null)).await.assert_status(401);
    }

    #[tokio::test]
    async fn send_controls_policy() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("SendControls").await["id"].as_str().unwrap().to_string();
        owner.add_org_member(&org_id, &member).await;
        let url = |atype: i32| format!("/api/organizations/{org_id}/policies/{atype}");
        let set =
            async |atype: i32, enabled: bool, data: serde_json::Value| owner.put(&url(atype), json!({ "policy": { "enabled": enabled, "data": data } })).await;
        let send = |change: serde_json::Value| {
            let mut send = json!({
                "type": 0, "key": "2.key|mac", "name": "2.name|mac", "disabled": false, "hideEmail": false,
                "deletionDate": chrono::Utc::now() + chrono::Duration::days(7), "text": { "text": "2.text|mac", "hidden": false },
            });
            send.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
            send
        };

        // Turned off as a whole, and the older policy says so too.
        set(21, true, json!({ "disableSend": true })).await.assert_ok();
        member.post("/api/sends", send(json!({}))).await.assert_status(400);
        owner.post("/api/sends", send(json!({}))).await.assert_ok();
        assert_eq!(owner.get(&url(6)).await.json()["enabled"], true);

        set(21, true, json!({ "disableHideEmail": true, "whoCanAccess": 1, "deletionHours": 24, "allowedSendTypes": [0] })).await.assert_ok();
        assert_eq!(owner.get(&url(6)).await.json()["enabled"], false);
        assert_eq!(owner.get(&url(7)).await.json()["data"]["disableHideEmail"], true);
        let tomorrow = chrono::Utc::now() + chrono::Duration::hours(24);
        let good = json!({ "password": "pw", "deletionDate": tomorrow });
        let with = |key: &str, value: serde_json::Value| {
            let mut changed = good.clone();
            changed[key] = value;
            send(changed)
        };
        for bad in [with("password", json!(null)), with("deletionDate", json!(tomorrow + chrono::Duration::days(1))), with("hideEmail", json!(true))] {
            member.post("/api/sends", bad).await.assert_status(400);
        }
        let mut file = with("type", json!(1));
        file["file"] = json!({ "fileName": "2.f|mac" });
        file["fileLength"] = json!(3);
        member.post("/api/sends/file/v2", file.clone()).await.assert_status(400);
        owner.post("/api/sends/file/v2", file).await.assert_ok();
        let created = member.post("/api/sends", send(good.clone())).await;
        created.assert_ok();
        let id = created.json()["id"].as_str().unwrap().to_string();
        member.put(&format!("/api/sends/{id}/remove-password"), json!({})).await.assert_status(400);
        member.put(&format!("/api/sends/{id}"), with("deletionDate", json!(tomorrow + chrono::Duration::days(1)))).await.assert_status(400);

        // An older client can change its part, and leaves the rest alone.
        set(7, false, json!(null)).await.assert_ok();
        let controls = owner.get(&url(21)).await.json();
        assert_eq!((&controls["enabled"], &controls["data"]["disableHideEmail"], &controls["data"]["whoCanAccess"]), (&json!(true), &json!(false), &json!(1)));

        // It can't demand what we don't support, but can always be turned off.
        set(21, true, json!({ "whoCanAccess": 2, "allowedDomains": "example.com" })).await.assert_status(400);
        set(21, false, json!(null)).await.assert_ok();
        member.post("/api/sends", send(json!({}))).await.assert_ok();
    }

    #[tokio::test]
    async fn older_send_policies_show_up_in_send_controls() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("SendLegacy").await["id"].as_str().unwrap().to_string();
        let url = format!("/api/organizations/{org_id}/policies");
        assert_eq!(owner.get(&format!("{url}/21")).await.json()["enabled"], false);
        owner.put(&format!("{url}/6"), json!({ "enabled": true, "data": null })).await.assert_ok();
        let policies = owner.get(&url).await.json();
        let controls = policies["data"].as_array().unwrap().iter().find(|p| p["type"] == 21).unwrap();
        assert_eq!((&controls["enabled"], &controls["data"]["disableSend"]), (&json!(true), &json!(true)));
    }

    async fn announce_file(owner: &TestClient, size: serde_json::Value) -> crate::test_harness::TestResponse {
        let deletion = (chrono::Utc::now() + chrono::Duration::days(7)).to_rfc3339();
        let body = json!({
            "type": 1, "key": "2.sendkey|mac", "name": "2.file|mac", "file": { "fileName": "2.f|mac" },
            "fileLength": size, "maxAccessCount": 1, "deletionDate": deletion, "disabled": false,
        });
        owner.post("/api/sends/file/v2", body).await
    }

    #[tokio::test]
    async fn announced_file_sizes_are_checked() {
        let owner = TestClient::register_and_login().await;
        for size in [json!(null), json!(-1), json!(550_502_401)] {
            announce_file(&owner, size).await.assert_status(400);
        }
        let announced = announce_file(&owner, json!(4)).await.json();
        let url = format!("/api{}", announced["url"].as_str().unwrap());
        let folder = url.rsplit_once('/').unwrap().0;
        owner.post_multipart(&url, &[("data", Some("2.f|mac"), b"longer")]).await.assert_status(400);
        owner.post_multipart(&format!("{folder}/{}", uuid::Uuid::new_v4()), &[("data", Some("2.f|mac"), b"file")]).await.assert_status(400);
        let text = owner.create_text_send("2.text|mac").await["id"].as_str().unwrap().to_string();
        let file_id = uuid::Uuid::new_v4();
        owner.post_multipart(&format!("/api/sends/{text}/file/{file_id}"), &[("data", Some("2.f|mac"), b"file")]).await.assert_status(400);
        owner.post_multipart(&url, &[("data", Some("2.f|mac"), b"file")]).await.assert_ok();
    }

    #[tokio::test]
    async fn an_announced_send_can_be_deleted_without_its_file() {
        let owner = TestClient::register_and_login().await;
        let id = announce_file(&owner, json!(4)).await.json()["sendResponse"]["id"].as_str().unwrap().to_string();
        owner.delete(&format!("/api/sends/{id}")).await.assert_ok();
        owner.get(&format!("/api/sends/{id}")).await.assert_status(400);
    }

    #[tokio::test]
    async fn only_the_file_of_the_send_counts() {
        let owner = TestClient::register_and_login().await;
        let announced = announce_file(&owner, json!(4)).await.json();
        let url = announced["url"].as_str().unwrap().to_string();
        owner.post_multipart(&format!("/api{url}"), &[("data", Some("2.f|mac"), b"file")]).await.assert_ok();
        let id = announced["sendResponse"]["id"].as_str().unwrap();
        let anyone = TestClient::new().await;
        let open = async |file: &str| anyone.post(&format!("/api/sends/{id}/access/file/{file}"), json!({})).await;
        open(&uuid::Uuid::new_v4().to_string()).await.assert_status(404);
        let file = url.rsplit('/').next().unwrap();
        open(file).await.assert_ok();
        open(file).await.assert_status(404);
    }

    #[tokio::test]
    async fn the_access_limit_holds_for_simultaneous_visitors() {
        let owner = TestClient::register_and_login().await;
        let mut send = owner.create_text_send("2.limited|mac").await;
        send["maxAccessCount"] = json!(3);
        let id = send["id"].as_str().unwrap().to_string();
        owner.put(&format!("/api/sends/{id}"), send.clone()).await.assert_ok();
        let anyone = TestClient::new().await;
        let url = format!("/api/sends/access/{}", send["accessId"].as_str().unwrap());
        let visits = futures::future::join_all((0..12).map(|_| anyone.post(&url, json!({})))).await;
        assert_eq!(visits.iter().filter(|v| v.status == 200).count(), 3);
        assert_eq!(owner.get(&format!("/api/sends/{id}")).await.json()["accessCount"], 3);
    }

    /// A visitor who comes while the owner saves is neither forgotten, nor undoes the change.
    #[tokio::test]
    async fn saving_keeps_the_access_count() {
        crate::test_harness::run_db_test(async |db| {
            let deletion = chrono::Utc::now() + chrono::Duration::days(1);
            let mut send = super::Send::new(super::SendType::Text, "2.old|mac".into(), json!({}), "2.key|mac".into(), deletion);
            send.save(db.conn()).await.unwrap();
            super::Send::register_access(db.conn(), send.uuid).await.unwrap().unwrap();
            send.name = "2.new|mac".into();
            send.save(db.conn()).await.unwrap();
            let stored = super::Send::register_access(db.conn(), send.uuid).await.unwrap().unwrap();
            assert_eq!((stored.access_count, stored.name.as_str()), (2, "2.new|mac"));
        })
        .await;
    }
}
