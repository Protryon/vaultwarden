use axol::prelude::*;
use chrono::Utc;
use log::warn;
use serde::Deserialize;
use uuid::Uuid;

use std::collections::HashSet;

use crate::{
    CONFIG, auth,
    db::{DB, Group, GroupUser, Invitation, Organization, OrganizationApiKey, User, UserOrgStatus, UserOrgType, UserOrganization},
    mail,
    util::AutoTxn,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgImportGroupData {
    name: String,
    external_id: String,
    member_external_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgImportUserData {
    email: String,
    external_id: String,
    deleted: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgImportData {
    groups: Vec<OrgImportGroupData>,
    members: Vec<OrgImportUserData>,
    overwrite_existing: bool,
    // LargeImport: bool, // For now this will not be used, upstream uses this to prevent syncs of more then 2000 users or groups without the flag set.
}

pub async fn ldap_import(conn: AutoTxn, token: PublicToken, data: Json<OrgImportData>) -> Result<()> {
    // Most of the logic for this function can be found here
    // https://github.com/bitwarden/server/blob/fd892b2ff4547648a276734fb2b14a8abae2c6f5/src/Core/Services/Implementations/OrganizationService.cs#L1797

    let org_id = token.0;
    let data = data.0;

    for user_data in &data.members {
        if user_data.deleted {
            // If user is marked for deletion and it exists, revoke it. Owners stay, whatever the directory says.
            if let Some(mut user_org) = UserOrganization::find_by_email_and_organization(&conn, &user_data.email, org_id).await?
                && user_org.atype != UserOrgType::Owner
            {
                user_org.revoke();
                user_org.save(&conn).await?;
            }

        // If user is part of the organization, restore it
        } else if let Some(mut user_org) = UserOrganization::find_by_email_and_organization(&conn, &user_data.email, org_id).await? {
            if user_org.revoked {
                user_org.restore();
                user_org.save(&conn).await?;
            }
        } else {
            // If user is not part of the organization
            let user = match User::find_by_email(&conn, &user_data.email.to_lowercase()).await? {
                Some(user) => user, // exists in vaultwarden
                None => {
                    // doesn't exist in vaultwarden
                    let mut new_user = User::new(user_data.email.clone());
                    new_user.set_external_id(Some(user_data.external_id.clone()));
                    new_user.save(&conn).await?;

                    if !CONFIG.mail_enabled() {
                        let invitation = Invitation::new(&new_user.email);
                        invitation.save(&conn).await?;
                    }
                    new_user
                }
            };
            let user_org_status = if CONFIG.mail_enabled() {
                UserOrgStatus::Invited
            } else {
                UserOrgStatus::Accepted // Automatically mark user as accepted if no email invites
            };

            let mut new_org_user = UserOrganization::new(user.uuid, org_id);
            new_org_user.access_all = false;
            new_org_user.atype = UserOrgType::User;
            new_org_user.status = user_org_status;

            new_org_user.save(&conn).await?;

            if CONFIG.mail_enabled() {
                let (org_name, org_email) = match Organization::get(&conn, org_id).await? {
                    Some(org) => (org.name, org.billing_email),
                    None => err!("Error looking up organization"),
                };

                mail::send_invite(&user, Some(org_id), &org_name, Some(org_email)).await?;
            }
        }
    }

    if CONFIG.advanced.org_groups_enabled {
        for group_data in &data.groups {
            let group_uuid = match Group::find_by_external_id_and_org(&conn, &group_data.external_id, org_id).await? {
                Some(group) => group.uuid,
                None => {
                    let mut group = Group::new(org_id, group_data.name.clone(), false, Some(group_data.external_id.clone()));
                    group.save(&conn).await?;
                    group.uuid
                }
            };

            GroupUser::delete_all_by_group(&conn, group_uuid).await?;

            for ext_id in &group_data.member_external_ids {
                if let Some(user) = User::find_by_external_id(&conn, ext_id).await?
                    && let Some(user_org) = UserOrganization::get(&conn, user.uuid, org_id).await?
                {
                    let group_user = GroupUser::new(group_uuid, user_org.user_uuid);
                    group_user.save(&conn).await?;
                }
            }
        }
    } else {
        warn!("Group support is disabled, groups will not be imported!");
    }

    // If this flag is enabled, any user that isn't provided in the Users list will be removed (by default they will be kept unless they have Deleted == true)
    if data.overwrite_existing {
        // Generate a HashSet to quickly verify if a member is listed or not.
        let sync_members: HashSet<String> = data.members.into_iter().map(|m| m.external_id).collect();
        for user_org in UserOrganization::find_by_org(&conn, org_id).await? {
            let Some(user_external_id) = User::get(&conn, user_org.user_uuid).await?.and_then(|u| u.external_id) else {
                continue;
            };
            if sync_members.contains(&user_external_id) {
                continue;
            }
            if user_org.atype == UserOrgType::Owner {
                continue;
            }
            user_org.delete(&conn).await?;
        }
    }

    conn.commit().await?;
    Ok(())
}

pub struct PublicToken(Uuid);

#[async_trait::async_trait]
impl<'a> FromRequestParts<'a> for PublicToken {
    async fn from_request_parts(req: RequestPartsRef<'a>) -> Result<Self> {
        let access_token =
            req.headers.get("authorization").and_then(|x| x.strip_prefix("Bearer ")).ok_or(Error::unauthorized("missing authorization header"))?;
        let claims = match auth::decode_api_org(access_token) {
            Ok(claims) => claims,
            Err(_) => err!("Invalid claim"),
        };
        // Check if time is between claims.nbf and claims.exp
        let time_now = Utc::now().timestamp();
        if time_now < claims.nbf {
            err!("Token issued in the future");
        }
        if time_now > claims.exp {
            err!("Token expired");
        }
        // Check if claims.sub is org_api_key.uuid
        // Check if claims.client_sub is org_api_key.org_uuid
        let conn = DB.get().await.ise()?;
        let org_uuid = match claims.client_id.strip_prefix("organization.").and_then(|x| Uuid::parse_str(x).ok()) {
            Some(uuid) => uuid,
            None => err!("Malformed client_id"),
        };
        let org_api_key = match OrganizationApiKey::find_by_org_uuid(&conn, org_uuid).await? {
            Some(org_api_key) => org_api_key,
            None => err!("Invalid client_id"),
        };
        if org_api_key.organization_uuid != claims.client_sub {
            err!("Token not issued for this org");
        }
        if org_api_key.uuid != claims.sub {
            err!("Token not issued for this client");
        }

        Ok(PublicToken(claims.client_sub))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use crate::test_harness::TestClient;

    /// A client with the token that the directory connector gets for the organization
    async fn connector(owner: &TestClient, org_id: &str) -> TestClient {
        let password = json!({ "masterPasswordHash": owner.master_password_hash });
        let key = owner.post(&format!("/api/organizations/{org_id}/api-key"), password).await;
        key.assert_ok();
        let (id, key) = (format!("organization.{org_id}"), key.json()["apiKey"].as_str().unwrap().to_string());
        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", id.as_str()),
            ("client_secret", key.as_str()),
            ("scope", "api.organization"),
            ("device_identifier", owner.device_id.as_str()),
            ("device_name", "connector"),
            ("device_type", "20"),
        ];
        let mut client = TestClient::new().await;
        let login = client.post_form("/identity/connect/token", &form).await;
        login.assert_ok();
        client.token = Some(login.json()["access_token"].as_str().unwrap().to_string());
        client
    }

    async fn members(owner: &TestClient, org_id: &str) -> Vec<Value> {
        owner.get(&format!("/api/organizations/{org_id}/users?includeGroups=true")).await.json()["data"].as_array().unwrap().clone()
    }

    #[tokio::test]
    async fn directory_import() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Directory").await["id"].as_str().unwrap().to_string();
        let connector = connector(&owner, &org_id).await;
        let path = "/api/public/organization/import";

        // An address without an account, and one with, written differently
        let new_email = format!("new-{}", member.email);
        let new = json!({ "email": new_email, "externalId": format!("new-{org_id}"), "deleted": false });
        let known = json!({ "email": member.email.to_uppercase(), "externalId": format!("known-{org_id}"), "deleted": false });
        let group = json!({ "name": "Staff", "externalId": format!("staff-{org_id}"), "memberExternalIds": [format!("new-{org_id}")] });
        let body = json!({ "groups": [group], "members": [new, known], "overwriteExisting": false, "largeImport": false });
        for _ in 0..2 {
            connector.post(path, body.clone()).await.assert_ok();
            assert_eq!(members(&owner, &org_id).await.len(), 3);
        }

        // Removed in the directory: revoked, but never an owner
        let deleted = |email: &str| json!({ "email": email, "externalId": "x", "deleted": true });
        let body = json!({ "groups": [], "members": [deleted(&member.email), deleted(&owner.email)], "overwriteExisting": false });
        connector.post(path, body).await.assert_ok();
        let all = members(&owner, &org_id).await;
        let status = |email: &str| all.iter().find(|m| m["email"] == email).unwrap()["status"].clone();
        assert_eq!((status(&member.email), status(&owner.email)), (json!(-1), json!(2)));

        // Whoever isn't in the directory anymore goes, if they came from there
        let body = json!({ "groups": [], "members": [], "overwriteExisting": true });
        connector.post(path, body).await.assert_ok();
        let all = members(&owner, &org_id).await;
        assert!(!all.iter().any(|m| m["email"] == new_email), "{all:?}");
        assert_eq!(all.len(), 2);
    }

    #[tokio::test]
    async fn needs_the_token_of_an_organization() {
        let user = TestClient::register_and_login().await;
        let body = json!({ "groups": [], "members": [], "overwriteExisting": true });
        assert!((400..500).contains(&user.post("/api/public/organization/import", body.clone()).await.status));
        TestClient::new().await.post("/api/public/organization/import", body).await.assert_status(401);
    }
}
