use axol::prelude::*;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use serde_with::serde_as;
use uuid::Uuid;

use crate::{
    CONFIG,
    api::core::accounts::NewCredentialsData,
    auth::{Headers, decode_emergency_access_invite},
    db::{
        Attachment, Cipher, Conn, DB, Device, EmergencyAccess, EmergencyAccessStatus, EmergencyAccessType, FullCipher, Invitation, OrganizationPolicy,
        TwoFactor, User, UserOrgType, UserOrganization,
    },
    mail,
    util::AutoTxn,
};

pub fn route(router: Router) -> Router {
    router
        .get("/emergency-access/trusted", get_contacts)
        .get("/emergency-access/granted", get_grantees)
        .get("/emergency-access/:emergency_id", get_emergency_access)
        .put("/emergency-access/:emergency_id", post_emergency_access)
        .delete("/emergency-access/:emergency_id", delete_emergency_access)
        .post("/emergency-access/:emergency_id/delete", delete_emergency_access)
        .post("/emergency-access/invite", send_invite)
        .post("/emergency-access/:emergency_id/reinvite", resend_invite)
        .post("/emergency-access/:emergency_id/accept", accept_invite)
        .post("/emergency-access/:emergency_id/confirm", confirm_emergency_access)
        .post("/emergency-access/:emergency_id/initiate", initiate_emergency_access)
        .post("/emergency-access/:emergency_id/approve", approve_emergency_access)
        .post("/emergency-access/:emergency_id/reject", reject_emergency_access)
        .post("/emergency-access/:emergency_id/view", view_emergency_access)
        .post("/emergency-access/:emergency_id/takeover", takeover_emergency_access)
        .post("/emergency-access/:emergency_id/password", password_emergency_access)
        .get("/emergency-access/:emergency_id/policies", policies_emergency_access)
        .get("/emergency-access/:emergency_id/:cipher_id/attachment/:attachment_id", get_emergency_access_attachment)
}

async fn get_contacts(headers: Headers) -> Result<Json<Value>> {
    check_emergency_access_allowed()?;
    let conn = DB.get().await.ise()?;

    let emergency_access_list = EmergencyAccess::find_all_by_grantor_uuid(&conn, headers.user.uuid).await?;
    let mut emergency_access_list_json = Vec::with_capacity(emergency_access_list.len());
    for ea in emergency_access_list {
        emergency_access_list_json.push(ea.to_json_grantee_details(&conn).await?);
    }

    Ok(Json(json!({
      "data": emergency_access_list_json,
      "object": "list",
      "continuationToken": null
    })))
}

async fn get_grantees(headers: Headers) -> Result<Json<Value>> {
    check_emergency_access_allowed()?;
    let conn = DB.get().await.ise()?;

    let emergency_access_list = EmergencyAccess::find_all_by_grantee_uuid(&conn, headers.user.uuid).await?;
    let mut emergency_access_list_json = Vec::with_capacity(emergency_access_list.len());
    for ea in emergency_access_list {
        emergency_access_list_json.push(ea.to_json_grantor_details(&conn).await?);
    }

    Ok(Json(json!({
      "data": emergency_access_list_json,
      "object": "list",
      "continuationToken": null
    })))
}

async fn get_emergency_access(Path(emergency_id): Path<Uuid>, headers: Headers) -> Result<Json<Value>> {
    check_emergency_access_allowed()?;
    let conn = DB.get().await.ise()?;

    match EmergencyAccess::get_with_grantor(&conn, emergency_id, headers.user.uuid).await? {
        Some(emergency_access) => Ok(Json(emergency_access.to_json_grantee_details(&conn).await?)),
        None => err!("Emergency access not valid."),
    }
}

#[serde_as]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmergencyAccessUpdateData {
    #[serde_as(as = "serde_with::PickFirst<(_, serde_with::DisplayFromStr)>")]
    r#type: EmergencyAccessType,
    wait_time_days: i32,
    key_encrypted: Option<String>,
}

async fn post_emergency_access(Path(emergency_id): Path<Uuid>, headers: Headers, data: Json<EmergencyAccessUpdateData>) -> Result<Json<Value>> {
    check_emergency_access_allowed()?;

    let data: EmergencyAccessUpdateData = data.0;
    let conn = DB.get().await.ise()?;

    let mut emergency_access = match EmergencyAccess::get_with_grantor(&conn, emergency_id, headers.user.uuid).await? {
        Some(emergency_access) => emergency_access,
        None => err!("Emergency access not valid."),
    };

    emergency_access.atype = data.r#type;
    emergency_access.wait_time_days = data.wait_time_days;
    if data.key_encrypted.is_some() {
        emergency_access.key_encrypted = data.key_encrypted;
    }

    emergency_access.save(&conn).await?;
    Ok(Json(emergency_access.to_json()))
}

async fn delete_emergency_access(Path(emergency_id): Path<Uuid>, headers: Headers) -> Result<()> {
    check_emergency_access_allowed()?;

    let grantor_user = headers.user;
    let conn = DB.get().await.ise()?;

    let emergency_access = match EmergencyAccess::get_with_grantor(&conn, emergency_id, grantor_user.uuid).await? {
        Some(emer) => {
            if emer.grantor_uuid != grantor_user.uuid && emer.grantee_uuid != Some(grantor_user.uuid) {
                err!("Emergency access not valid.")
            }
            emer
        }
        None => err!("Emergency access not valid."),
    };
    emergency_access.delete(&conn).await?;
    Ok(())
}

#[serde_as]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmergencyAccessInviteData {
    email: String,
    #[serde_as(as = "serde_with::PickFirst<(_, serde_with::DisplayFromStr)>")]
    r#type: EmergencyAccessType,
    wait_time_days: i32,
}

async fn send_invite(conn: AutoTxn, headers: Headers, data: Json<EmergencyAccessInviteData>) -> Result<()> {
    check_emergency_access_allowed()?;

    let data: EmergencyAccessInviteData = data.0;
    let email = data.email.to_lowercase();
    let wait_time_days = data.wait_time_days;

    let emergency_access_status = EmergencyAccessStatus::Invited;

    let grantor_user = headers.user;

    // avoid setting yourself as emergency contact
    if email == grantor_user.email {
        err!("You can not set yourself as an emergency contact.")
    }

    let grantee_user = match User::find_by_email(&conn, &email).await? {
        None => {
            if !CONFIG.settings.invitations_allowed {
                err!(format!("Grantee user does not exist: {}", &email))
            }

            if !CONFIG.is_email_domain_allowed(&email) {
                err!("Email domain not eligible for invitations")
            }

            if !CONFIG.mail_enabled() {
                let invitation = Invitation::new(&email);
                invitation.save(&conn).await?;
            }

            let mut user = User::new(email.clone());
            user.save(&conn).await?;
            user
        }
        Some(user) => user,
    };

    if EmergencyAccess::find_by_grantor_uuid_and_grantee_uuid_or_email(&conn, grantor_user.uuid, grantee_user.uuid, &grantee_user.email).await?.is_some() {
        err!(format!("Grantee user already invited: {}", &grantee_user.email))
    }

    let mut new_emergency_access = EmergencyAccess::new(grantor_user.uuid, grantee_user.email, emergency_access_status, data.r#type, wait_time_days);
    new_emergency_access.save(&conn).await?;

    if CONFIG.mail_enabled() {
        mail::send_emergency_access_invite(
            &new_emergency_access.email.expect("Grantee email does not exists"),
            grantee_user.uuid,
            new_emergency_access.uuid,
            &grantor_user.name,
            &grantor_user.email,
        )
        .await?;
    } else {
        // Automatically mark user as accepted if no email invites
        match User::find_by_email(&conn, &email).await? {
            Some(user) => accept_invite_process(user.uuid, &mut new_emergency_access, &email, &conn).await?,
            None => err!("Grantee user not found."),
        }
    }

    conn.commit().await?;

    Ok(())
}

async fn resend_invite(Path(emergency_id): Path<Uuid>, headers: Headers) -> Result<()> {
    check_emergency_access_allowed()?;
    let conn = DB.get().await.ise()?;

    let mut emergency_access = match EmergencyAccess::get_with_grantor(&conn, emergency_id, headers.user.uuid).await? {
        Some(emer) => emer,
        None => err!("Emergency access not valid."),
    };

    if emergency_access.grantor_uuid != headers.user.uuid {
        err!("Emergency access not valid.");
    }

    if emergency_access.status != EmergencyAccessStatus::Invited {
        err!("The grantee user is already accepted or confirmed to the organization");
    }

    let email = match emergency_access.email.clone() {
        Some(email) => email,
        None => err!("Email not valid."),
    };

    let grantee_user = match User::find_by_email(&conn, &email).await? {
        Some(user) => user,
        None => err!("Grantee user not found."),
    };

    let grantor_user = headers.user;

    if CONFIG.mail_enabled() {
        mail::send_emergency_access_invite(&email, grantor_user.uuid, emergency_access.uuid, &grantor_user.name, &grantor_user.email).await?;
    } else {
        if Invitation::find_by_email(&conn, &email).await?.is_none() {
            let invitation = Invitation::new(&email);
            invitation.save(&conn).await?;
        }

        // Automatically mark user as accepted if no email invites
        accept_invite_process(grantee_user.uuid, &mut emergency_access, &email, &conn).await?;
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcceptData {
    token: String,
}

async fn accept_invite(Path(emergency_id): Path<Uuid>, headers: Headers, data: Json<AcceptData>) -> Result<()> {
    check_emergency_access_allowed()?;

    let data: AcceptData = data.0;
    let token = &data.token;
    let claims = decode_emergency_access_invite(token)?;

    // This can happen if the user who received the invite used a different email to signup.
    // Since we do not know if this is intented, we error out here and do nothing with the invite.
    if claims.email != headers.user.email {
        err!("Claim email does not match current users email")
    }
    let conn = DB.get().await.ise()?;

    let grantee_user = match User::find_by_email(&conn, &claims.email).await? {
        Some(user) => {
            Invitation::take(&conn, &claims.email).await?;
            user
        }
        None => err!("Invited user not found"),
    };

    let mut emergency_access = match EmergencyAccess::get(&conn, emergency_id).await? {
        Some(emer) => emer,
        None => err!("Emergency access not valid."),
    };

    // get grantor user to send Accepted email
    let grantor_user = match User::get(&conn, emergency_access.grantor_uuid).await? {
        Some(user) => user,
        None => err!("Grantor user not found."),
    };

    if emergency_id == claims.emer_id && grantor_user.name == claims.grantor_name && grantor_user.email == claims.grantor_email {
        accept_invite_process(grantee_user.uuid, &mut emergency_access, &grantee_user.email, &conn).await?;

        if CONFIG.mail_enabled() {
            mail::send_emergency_access_invite_accepted(&grantor_user.email, &grantee_user.email).await?;
        }

        Ok(())
    } else {
        err!("Emergency access invitation error.")
    }
}

async fn accept_invite_process(grantee_uuid: Uuid, emergency_access: &mut EmergencyAccess, grantee_email: &str, conn: &Conn) -> Result<()> {
    if emergency_access.email.is_none() || emergency_access.email.as_ref().unwrap() != grantee_email {
        err!("User email does not match invite.");
    }

    if emergency_access.status == EmergencyAccessStatus::Accepted {
        err!("Emergency contact already accepted.");
    }

    emergency_access.status = EmergencyAccessStatus::Accepted;
    emergency_access.grantee_uuid = Some(grantee_uuid);
    emergency_access.email = None;
    emergency_access.save(conn).await
}

#[derive(Deserialize)]
struct ConfirmData {
    #[serde(alias = "Key")]
    key: String,
}

async fn confirm_emergency_access(Path(emergency_id): Path<Uuid>, headers: Headers, data: Json<ConfirmData>) -> Result<Json<Value>> {
    check_emergency_access_allowed()?;

    let confirming_user = headers.user;
    let data: ConfirmData = data.0;
    let key = data.key;
    let conn = DB.get().await.ise()?;

    let mut emergency_access = match EmergencyAccess::get_with_grantor(&conn, emergency_id, confirming_user.uuid).await? {
        Some(emer) => emer,
        None => err!("Emergency access not valid."),
    };

    if emergency_access.status != EmergencyAccessStatus::Accepted || emergency_access.grantor_uuid != confirming_user.uuid {
        err!("Emergency access not valid.")
    }

    let grantor_user = match User::get(&conn, confirming_user.uuid).await? {
        Some(user) => user,
        None => err!("Grantor user not found."),
    };

    if let Some(grantee_uuid) = emergency_access.grantee_uuid {
        let grantee_user = match User::get(&conn, grantee_uuid).await? {
            Some(user) => user,
            None => err!("Grantee user not found."),
        };

        emergency_access.status = EmergencyAccessStatus::Confirmed;
        emergency_access.key_encrypted = Some(key);
        emergency_access.email = None;

        emergency_access.save(&conn).await?;

        if CONFIG.mail_enabled() {
            mail::send_emergency_access_invite_confirmed(&grantee_user.email, &grantor_user.name).await?;
        }
        Ok(Json(emergency_access.to_json()))
    } else {
        err!("Grantee user not found.")
    }
}

async fn initiate_emergency_access(Path(emergency_id): Path<Uuid>, headers: Headers) -> Result<Json<Value>> {
    check_emergency_access_allowed()?;

    let initiating_user = headers.user;
    let conn = DB.get().await.ise()?;

    let mut emergency_access = match EmergencyAccess::get_with_grantee(&conn, emergency_id, initiating_user.uuid).await? {
        Some(emer) => emer,
        None => err!("Emergency access not valid."),
    };

    if emergency_access.status != EmergencyAccessStatus::Confirmed || emergency_access.grantee_uuid != Some(initiating_user.uuid) {
        err!("Emergency access not valid.")
    }

    let grantor_user = match User::get(&conn, emergency_access.grantor_uuid).await? {
        Some(user) => user,
        None => err!("Grantor user not found."),
    };

    let now = Utc::now();
    emergency_access.status = EmergencyAccessStatus::RecoveryInitiated;
    emergency_access.updated_at = now;
    emergency_access.recovery_initiated_at = Some(now);
    emergency_access.last_notification_at = Some(now);
    emergency_access.save(&conn).await?;

    if CONFIG.mail_enabled() {
        mail::send_emergency_access_recovery_initiated(
            &grantor_user.email,
            &initiating_user.name,
            emergency_access.get_type_as_str(),
            &emergency_access.wait_time_days,
        )
        .await?;
    }
    Ok(Json(emergency_access.to_json()))
}

async fn approve_emergency_access(Path(emergency_id): Path<Uuid>, headers: Headers) -> Result<Json<Value>> {
    check_emergency_access_allowed()?;
    let conn = DB.get().await.ise()?;

    let mut emergency_access = match EmergencyAccess::get_with_grantor(&conn, emergency_id, headers.user.uuid).await? {
        Some(emer) => emer,
        None => err!("Emergency access not valid."),
    };

    if emergency_access.status != EmergencyAccessStatus::RecoveryInitiated || emergency_access.grantor_uuid != headers.user.uuid {
        err!("Emergency access not valid.")
    }

    let grantor_user = match User::get(&conn, headers.user.uuid).await? {
        Some(user) => user,
        None => err!("Grantor user not found."),
    };

    if let Some(grantee_uuid) = emergency_access.grantee_uuid {
        let grantee_user = match User::get(&conn, grantee_uuid).await? {
            Some(user) => user,
            None => err!("Grantee user not found."),
        };

        emergency_access.status = EmergencyAccessStatus::RecoveryApproved;
        emergency_access.save(&conn).await?;

        if CONFIG.mail_enabled() {
            mail::send_emergency_access_recovery_approved(&grantee_user.email, &grantor_user.name).await?;
        }
        Ok(Json(emergency_access.to_json()))
    } else {
        err!("Grantee user not found.")
    }
}

async fn reject_emergency_access(Path(emergency_id): Path<Uuid>, headers: Headers) -> Result<Json<Value>> {
    check_emergency_access_allowed()?;
    let conn = DB.get().await.ise()?;

    let mut emergency_access = match EmergencyAccess::get_with_grantor(&conn, emergency_id, headers.user.uuid).await? {
        Some(emer) => emer,
        None => err!("Emergency access not valid."),
    };

    if (emergency_access.status != EmergencyAccessStatus::RecoveryInitiated && emergency_access.status != EmergencyAccessStatus::RecoveryApproved)
        || emergency_access.grantor_uuid != headers.user.uuid
    {
        err!("Emergency access not valid.")
    }

    let grantor_user = match User::get(&conn, headers.user.uuid).await? {
        Some(user) => user,
        None => err!("Grantor user not found."),
    };

    if let Some(grantee_uuid) = emergency_access.grantee_uuid {
        let grantee_user = match User::get(&conn, grantee_uuid).await? {
            Some(user) => user,
            None => err!("Grantee user not found."),
        };

        emergency_access.status = EmergencyAccessStatus::Confirmed;
        emergency_access.save(&conn).await?;

        if CONFIG.mail_enabled() {
            mail::send_emergency_access_recovery_rejected(&grantee_user.email, &grantor_user.name).await?;
        }
        Ok(Json(emergency_access.to_json()))
    } else {
        err!("Grantee user not found.")
    }
}

async fn view_emergency_access(Path(emergency_id): Path<Uuid>, headers: Headers) -> Result<Json<Value>> {
    check_emergency_access_allowed()?;
    let conn = DB.get().await.ise()?;

    let emergency_access = match EmergencyAccess::get_with_grantee(&conn, emergency_id, headers.user.uuid).await? {
        Some(emer) => emer,
        None => err!("Emergency access not valid."),
    };

    if !is_valid_request(&emergency_access, headers.user.uuid, EmergencyAccessType::View) {
        err!("Emergency access not valid.")
    }

    // Only what the grantor owns: the grantee gets no key for the items of the grantor's organizations.
    let ciphers = FullCipher::find_by_user(&conn, emergency_access.grantor_uuid).await?;
    let ciphers_json = ciphers.iter().filter(|x| x.cipher.organization_uuid.is_none()).map(|x| x.to_json(true)).collect::<Vec<_>>();

    Ok(Json(json!({
      "ciphers": ciphers_json,
      "keyEncrypted": &emergency_access.key_encrypted,
      "object": "emergencyAccessView",
    })))
}

/// The download link of an attachment in a vault opened with [`view_emergency_access`].
async fn get_emergency_access_attachment(Path((emergency_id, cipher_id, attachment_id)): Path<(Uuid, Uuid, Uuid)>, headers: Headers) -> Result<Json<Value>> {
    check_emergency_access_allowed()?;
    let conn = DB.get().await.ise()?;

    let emergency_access = match EmergencyAccess::get_with_grantee(&conn, emergency_id, headers.user.uuid).await? {
        Some(emer) if is_valid_request(&emer, headers.user.uuid, EmergencyAccessType::View) => emer,
        _ => err!("Emergency access not valid."),
    };

    match Cipher::get(&conn, cipher_id).await? {
        Some(cipher) if cipher.user_uuid == Some(emergency_access.grantor_uuid) && cipher.organization_uuid.is_none() => {}
        _ => err!("Cipher doesn't exist"),
    }
    match Attachment::get_with_cipher(&conn, attachment_id, cipher_id).await? {
        Some(attachment) => Ok(Json(attachment.to_json())),
        None => err!("Attachment doesn't exist"),
    }
}

async fn takeover_emergency_access(Path(emergency_id): Path<Uuid>, headers: Headers) -> Result<Json<Value>> {
    check_emergency_access_allowed()?;
    let conn = DB.get().await.ise()?;

    let requesting_user = headers.user;
    let emergency_access = match EmergencyAccess::get_with_grantee(&conn, emergency_id, requesting_user.uuid).await? {
        Some(emer) => emer,
        None => err!("Emergency access not valid."),
    };

    if !is_valid_request(&emergency_access, requesting_user.uuid, EmergencyAccessType::Takeover) {
        err!("Emergency access not valid.")
    }

    let grantor_user = match User::get(&conn, emergency_access.grantor_uuid).await? {
        Some(user) => user,
        None => err!("Grantor user not found."),
    };

    let result = json!({
        "kdf": grantor_user.client_kdf_type,
        "kdfIterations": grantor_user.client_kdf_iter,
        "kdfMemory": grantor_user.client_kdf_memory,
        "kdfParallelism": grantor_user.client_kdf_parallelism,
        "salt": grantor_user.email,
        "keyEncrypted": &emergency_access.key_encrypted,
        "object": "emergencyAccessTakeover",
    });

    Ok(Json(result))
}

async fn password_emergency_access(conn: AutoTxn, Path(emergency_id): Path<Uuid>, headers: Headers, data: Json<NewCredentialsData>) -> Result<()> {
    check_emergency_access_allowed()?;

    let requesting_user = headers.user;
    let emergency_access = match EmergencyAccess::get_with_grantee(&conn, emergency_id, requesting_user.uuid).await? {
        Some(emer) => emer,
        None => err!("Emergency access not valid."),
    };

    if !is_valid_request(&emergency_access, requesting_user.uuid, EmergencyAccessType::Takeover) {
        err!("Emergency access not valid.")
    }

    let mut grantor_user = match User::get(&conn, emergency_access.grantor_uuid).await? {
        Some(user) => user,
        None => err!("Grantor user not found."),
    };

    // change grantor_user password
    let new = data.0.validate_keeping_kdf(&grantor_user)?;
    grantor_user.set_password(&new.master_password_hash, Some(new.key), true, None, &conn).await?;
    grantor_user.save(&conn).await?;

    // Disable TwoFactor providers since they will otherwise block logins
    TwoFactor::delete_all_by_user(&conn, grantor_user.uuid).await?;
    Device::clear_twofactor_remember_by_user(&conn, grantor_user.uuid).await?;

    // Remove grantor from all organisations unless Owner
    for user_org in UserOrganization::find_by_user(&conn, grantor_user.uuid).await? {
        if user_org.atype != UserOrgType::Owner {
            user_org.delete(&conn).await?;
        }
    }
    conn.commit().await?;
    Ok(())
}

async fn policies_emergency_access(Path(emergency_id): Path<Uuid>, headers: Headers) -> Result<Json<Value>> {
    let requesting_user = headers.user;
    let conn = DB.get().await.ise()?;

    let emergency_access = match EmergencyAccess::get_with_grantee(&conn, emergency_id, requesting_user.uuid).await? {
        Some(emer) => emer,
        None => err!("Emergency access not valid."),
    };

    if !is_valid_request(&emergency_access, requesting_user.uuid, EmergencyAccessType::Takeover) {
        err!("Emergency access not valid.")
    }

    let grantor_user = match User::get(&conn, emergency_access.grantor_uuid).await? {
        Some(user) => user,
        None => err!("Grantor user not found."),
    };

    let policies = OrganizationPolicy::find_confirmed_by_user(&conn, grantor_user.uuid).await?;
    let policies_json: Vec<Value> = policies.iter().map(OrganizationPolicy::to_json).collect();

    Ok(Json(json!({
        "data": policies_json,
        "object": "list",
        "continuationToken": null
    })))
}

fn is_valid_request(emergency_access: &EmergencyAccess, requesting_user_uuid: Uuid, requested_access_type: EmergencyAccessType) -> bool {
    emergency_access.grantee_uuid.is_some()
        && emergency_access.grantee_uuid == Some(requesting_user_uuid)
        && emergency_access.status == EmergencyAccessStatus::RecoveryApproved
        && emergency_access.atype == requested_access_type
}

fn check_emergency_access_allowed() -> Result<()> {
    if !CONFIG.settings.emergency_access_allowed {
        err!("Emergency access is not allowed.")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::test_harness::TestClient;

    #[tokio::test]
    async fn invite_and_confirm_emergency_contact() {
        let grantor = TestClient::register_and_login().await;
        let grantee = TestClient::register_and_login().await;

        let id = grantor.add_emergency_contact(&grantee, 1).await; // Takeover

        // Grantor's trusted list shows the contact as Confirmed (status 2).
        let trusted = grantor.get("/api/emergency-access/trusted").await;
        trusted.assert_ok();
        let entry = trusted.json()["data"].as_array().unwrap()[0].clone();
        assert_eq!(entry["id"].as_str().unwrap(), id.to_string());
        assert_eq!(entry["status"], 2, "contact should be Confirmed: {}", trusted.body);

        // Grantee sees the grantor in their granted list.
        let granted = grantee.get("/api/emergency-access/granted").await;
        granted.assert_ok();
        assert!(!granted.json()["data"].as_array().unwrap().is_empty(), "grantee should see a grantor: {}", granted.body);
    }

    #[tokio::test]
    async fn recovery_initiate_and_approve() {
        let grantor = TestClient::register_and_login().await;
        let grantee = TestClient::register_and_login().await;
        let id = grantor.add_emergency_contact(&grantee, 1).await;

        // Grantee initiates recovery → RecoveryInitiated (status 3).
        let initiated = grantee.post(&format!("/api/emergency-access/{id}/initiate"), json!({})).await;
        initiated.assert_ok();
        assert_eq!(initiated.json()["status"], 3, "should be RecoveryInitiated: {}", initiated.body);

        // Grantor approves → RecoveryApproved (status 4).
        let approved = grantor.post(&format!("/api/emergency-access/{id}/approve"), json!({})).await;
        approved.assert_ok();
        assert_eq!(approved.json()["status"], 4, "should be RecoveryApproved: {}", approved.body);
    }

    #[tokio::test]
    async fn grantor_can_reject_recovery() {
        let grantor = TestClient::register_and_login().await;
        let grantee = TestClient::register_and_login().await;
        let id = grantor.add_emergency_contact(&grantee, 1).await;

        grantee.post(&format!("/api/emergency-access/{id}/initiate"), json!({})).await.assert_ok();

        // Grantor rejects → back to Confirmed (status 2).
        let rejected = grantor.post(&format!("/api/emergency-access/{id}/reject"), json!({})).await;
        rejected.assert_ok();
        assert_eq!(rejected.json()["status"], 2, "reject should return to Confirmed: {}", rejected.body);
    }

    #[tokio::test]
    async fn delete_emergency_contact() {
        let grantor = TestClient::register_and_login().await;
        let grantee = TestClient::register_and_login().await;
        let id = grantor.add_emergency_contact(&grantee, 0).await; // View

        grantor.delete(&format!("/api/emergency-access/{id}")).await.assert_ok();

        let trusted = grantor.get("/api/emergency-access/trusted").await;
        trusted.assert_ok();
        assert!(trusted.json()["data"].as_array().unwrap().is_empty(), "contact should be removed: {}", trusted.body);
    }

    #[tokio::test]
    async fn emergency_access_requires_auth() {
        let client = TestClient::new().await;
        client.get("/api/emergency-access/trusted").await.assert_status(401);
    }

    async fn approved_contact(atype: i32) -> (TestClient, TestClient, String) {
        let grantor = TestClient::register_and_login().await;
        let grantee = TestClient::register_and_login().await;
        let url = format!("/api/emergency-access/{}", grantor.add_emergency_contact(&grantee, atype).await);
        grantee.post(&format!("{url}/initiate"), json!({})).await.assert_ok();
        grantor.post(&format!("{url}/approve"), json!({})).await.assert_ok();
        (grantor, grantee, url)
    }

    #[tokio::test]
    async fn view_shows_only_the_grantors_own_items() {
        let (grantor, grantee, url) = approved_contact(0).await;
        let own = grantor.create_login_cipher("2.grantor|mac").await["id"].as_str().unwrap().to_string();
        let others = grantee.create_login_cipher("2.grantee|mac").await["id"].as_str().unwrap().to_string();
        let org_id = grantor.create_org("Private").await["id"].as_str().unwrap().to_string();
        let collection = grantor.create_org_collection(&org_id, "2.col|mac").await;
        grantor.create_org_cipher(&org_id, &collection, "2.org|mac").await;

        let view = grantee.post(&format!("{url}/view"), json!({})).await;
        view.assert_ok();
        let ids: Vec<_> = view.json()["ciphers"].as_array().unwrap().iter().map(|c| c["id"].as_str().unwrap().to_string()).collect();
        assert_eq!(ids, std::slice::from_ref(&own));

        let mut attachments = Vec::new();
        for (client, cipher) in [(&grantor, &own), (&grantee, &others)] {
            let fields: [(&str, Option<&str>, &[u8]); 2] = [("key", None, b"2.key|mac"), ("data", Some("2.file|mac"), b"content")];
            let uploaded = client.post_multipart(&format!("/api/ciphers/{cipher}/attachment"), &fields).await;
            uploaded.assert_ok();
            attachments.push(uploaded.json()["attachments"][0]["id"].as_str().unwrap().to_string());
        }
        let link = grantee.get(&format!("{url}/{own}/attachment/{}", attachments[0])).await;
        link.assert_ok();
        assert!(link.json()["url"].as_str().is_some_and(|u| u.contains(&attachments[0])));
        // Neither an item that isn't the grantor's, nor an attachment of another item.
        grantee.get(&format!("{url}/{others}/attachment/{}", attachments[1])).await.assert_status(400);
        grantee.get(&format!("{url}/{own}/attachment/{}", attachments[1])).await.assert_status(400);
        grantor.get(&format!("{url}/{own}/attachment/{}", attachments[0])).await.assert_status(400);
    }

    #[tokio::test]
    async fn takeover_accepts_both_password_formats() {
        let (mut grantor, grantee, url) = approved_contact(1).await;
        let takeover = grantee.post(&format!("{url}/takeover"), json!({})).await;
        takeover.assert_ok();
        assert_eq!(takeover.json()["salt"], grantor.email.as_str());

        let nested = |iterations: i64| {
            let kdf = json!({ "kdfType": 0, "iterations": iterations });
            json!({
                "authenticationData": { "kdf": kdf, "salt": grantor.email, "masterPasswordAuthenticationHash": "nested" },
                "unlockData": { "kdf": kdf, "salt": grantor.email, "masterKeyWrappedUserKey": "2.nested|mac" },
            })
        };
        let iterations = takeover.json()["kdfIterations"].as_i64().unwrap();
        let (good, other_kdf) = (nested(iterations), nested(iterations + 1));
        let password_url = format!("{url}/password");
        grantee.post(&password_url, other_kdf).await.assert_status(400);
        grantee.post(&password_url, good).await.assert_ok();
        grantor.master_password_hash = "nested".into();
        grantor.login().await;

        grantee.post(&password_url, json!({ "newMasterPasswordHash": "flat", "key": "2.flat|mac" })).await.assert_ok();
        grantor.master_password_hash = "flat".into();
        grantor.login().await;
    }

    #[tokio::test]
    async fn contact_opens_an_attachment_until_removed() {
        let grantor = TestClient::register_and_login().await;
        let contact = TestClient::register_and_login().await;
        let id = grantor.create_login_cipher("2.item|mac").await["id"].as_str().unwrap().to_string();
        let parts = [("key", None, &b"2.key|mac"[..]), ("data", Some("2.file|mac"), &b"content"[..])];
        let item = grantor.post_multipart(&format!("/api/ciphers/{id}/attachment"), &parts).await.json();
        let attachment = item["attachments"][0]["id"].as_str().unwrap().to_string();

        let access = format!("/api/emergency-access/{}", grantor.add_emergency_contact(&contact, 0).await);
        let file = format!("{access}/{id}/attachment/{attachment}");
        contact.get(&file).await.assert_status(400);
        contact.post(&format!("{access}/initiate"), json!(null)).await.assert_ok();
        contact.get(&file).await.assert_status(400);
        grantor.post(&format!("{access}/approve"), json!(null)).await.assert_ok();
        assert_eq!(contact.get(&file).await.json()["id"], attachment);
        // Only a pending invitation can be sent again
        grantor.post(&format!("{access}/reinvite"), json!(null)).await.assert_status(400);

        grantor.post(&format!("{access}/delete"), json!(null)).await.assert_ok();
        contact.get(&file).await.assert_status(400);
    }

    #[tokio::test]
    async fn a_rejected_request_does_not_time_out_into_an_approval() {
        use crate::db::{EmergencyAccess, EmergencyAccessStatus, EmergencyAccessType, User};
        crate::test_harness::run_db_test(async |db| {
            let (mut grantor, mut grantee) = (User::new("grantor@example.test".into()), User::new("grantee@example.test".into()));
            grantor.save(db.conn()).await.unwrap();
            grantee.save(db.conn()).await.unwrap();
            let mut access = EmergencyAccess::new(grantor.uuid, grantee.email.clone(), EmergencyAccessStatus::RecoveryInitiated, EmergencyAccessType::View, 1);
            access.grantee_uuid = Some(grantee.uuid);
            // Postgres stores microseconds
            access.recovery_initiated_at = chrono::DateTime::from_timestamp_micros(1_700_000_000_000_000);
            access.save(db.conn()).await.unwrap();
            let mut seen_by_job = EmergencyAccess::find_all_recoveries_initiated(db.conn()).await.unwrap().remove(0);

            access.status = EmergencyAccessStatus::Confirmed;
            access.save(db.conn()).await.unwrap();
            assert!(!seen_by_job.approve_timed_out(db.conn(), chrono::Utc::now()).await.unwrap());

            access.status = EmergencyAccessStatus::RecoveryInitiated;
            access.save(db.conn()).await.unwrap();
            assert!(seen_by_job.approve_timed_out(db.conn(), chrono::Utc::now()).await.unwrap());
        })
        .await;
    }
}
