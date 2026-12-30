use std::collections::HashSet;
use std::str::FromStr;

use axol::prelude::*;
use chrono::Utc;
use log::{debug, error};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use serde_with::serde_as;
use uuid::Uuid;

use super::accounts::NewCredentialsData;
use super::two_factor::remove_from_orgs_requiring_2fa;
use crate::api::{PasswordData, UpdateType, ws_users};
use crate::auth::{Headers, ManagerHeaders, ManagerHeadersLoose, OrgAdminHeaders, OrgHeaders, OrgOwnerHeaders, decode_invite};
use crate::db::{
    Cipher, Collection, CollectionCipher, CollectionGroup, CollectionUser, Conn, DB, Device, EventType, FullCipher, Group, GroupUser, Invitation, KeyId,
    OrgPolicyErr, OrgPolicyType, Organization, OrganizationApiKey, OrganizationPolicy, TwoFactor, User, UserOrgStatus, UserOrgType, UserOrganization,
};
use crate::events::log_event;
use crate::util::{AutoTxn, json_list};
use crate::{CONFIG, mail, util::convert_json_key_lcase_first};

pub fn route(router: Router) -> Router {
    router
        .post("/organizations", create_organization)
        .delete("/organizations/:org_uuid", delete_organization)
        .post("/organizations/:org_uuid/delete", delete_organization)
        .post("/organizations/:org_uuid/leave", leave_organization)
        .get("/organizations/:org_uuid", get_organization)
        .put("/organizations/:org_uuid", post_organization)
        .post("/organizations/:org_uuid", post_organization)
        .get("/collections", get_user_collections)
        // actually should be :identifier, but axum panics...
        .get("/organizations/:org_uuid/auto-enroll-status", get_auto_enroll_status)
        .get("/organizations/:org_uuid/collections", get_org_collections)
        .get("/organizations/:org_uuid/collections/details", get_org_collections_details)
        .post("/organizations/:org_uuid/collections", post_organization_collections)
        .put("/organizations/:org_uuid/collections/:col_id", post_organization_collection_update)
        .post("/organizations/:org_uuid/collections/:col_id", post_organization_collection_update)
        .delete("/organizations/:org_uuid/collections/:col_id/user/:user_id", delete_organization_collection_user)
        .post("/organizations/:org_uuid/collections/:col_id/delete-user/:user_id", delete_organization_collection_user)
        .delete("/organizations/:org_uuid/collections/:col_id", delete_organization_collection)
        .post("/organizations/:org_uuid/collections/:col_id/delete", post_organization_collection_delete)
        .delete("/organizations/:org_uuid/collections", bulk_delete_organization_collections)
        .get("/organizations/:org_uuid/collections/:col_id/details", get_org_collection_detail)
        .get("/organizations/:org_uuid/collections/:col_id/users", get_collection_users)
        .put("/organizations/:org_uuid/collections/:col_id/users", put_collection_users)
        .post("/organizations/:org_uuid/collections/bulk-access", post_bulk_collection_access)
        .get("/ciphers/organization-details", get_org_details)
        .get("/ciphers/organization-details/assigned", get_assigned_org_details)
        .get("/organizations/:org_uuid/users", get_org_users)
        .get("/organizations/:org_uuid/users/mini-details", get_org_users_mini_details)
        .post("/organizations/:org_uuid/keys", post_org_keys)
        .post("/organizations/:org_uuid/users/invite", send_invite)
        .post("/organizations/:org_uuid/users/reinvite", bulk_reinvite_user)
        .post("/organizations/:org_uuid/users/:user_id/reinvite", reinvite_user)
        .post("/organizations/:org_uuid/users/:user_id/accept", accept_invite)
        .post("/organizations/:org_uuid/users/confirm", bulk_confirm_invite)
        .post("/organizations/:org_uuid/users/:user_id/confirm", confirm_invite)
        .get("/organizations/:org_uuid/users/:user_id", get_user)
        .put("/organizations/:org_uuid/users/:user_id", edit_user)
        .post("/organizations/:org_uuid/users/:user_id", edit_user)
        .delete("/organizations/:org_uuid/users", bulk_delete_user)
        .delete("/organizations/:org_uuid/users/:user_id", delete_user)
        .post("/organizations/:org_uuid/users/:user_id/delete", delete_user)
        .post("/organizations/:org_uuid/users/public-keys", bulk_public_keys)
        .post("/ciphers/import-organization", post_org_import)
        .get("/organizations/:org_uuid/domain", get_claimed_domains)
        .get("/organizations/:org_uuid/policies", list_policies)
        .get("/organizations/:org_uuid/policies/token", list_policies_token)
        .get("/organizations/:org_uuid/policies/invited-user", list_policies_invited_user)
        .get("/organizations/:org_uuid/policies/master-password", get_master_password_policy)
        .get("/organizations/:org_uuid/policies/:pol_type", get_policy)
        .put("/organizations/:org_uuid/policies/:pol_type", put_policy)
        .get("/organizations/:org_uuid/tax", get_organization_tax)
        .get("/plans", get_plans)
        //TODO: unnecessary in axol right?
        .get("/plans/", get_plans)
        .get("/plans/sales-tax-rates", get_plans_tax_rates)
        .post("/organizations/:org_uuid/import", import)
        .put("/organizations/:org_uuid/users/:user_id/deactivate", revoke_organization_user)
        .put("/organizations/:org_uuid/users/deactivate", bulk_revoke_organization_user)
        .put("/organizations/:org_uuid/users/:user_id/revoke", revoke_organization_user)
        .put("/organizations/:org_uuid/users/revoke", bulk_revoke_organization_user)
        .put("/organizations/:org_uuid/users/:user_id/activate", restore_organization_user)
        .put("/organizations/:org_uuid/users/activate", bulk_restore_organization_user)
        .put("/organizations/:org_uuid/users/:user_id/restore", restore_organization_user)
        .put("/organizations/:org_uuid/users/:user_id/restore/vnext", restore_organization_user)
        .put("/organizations/:org_uuid/users/restore", bulk_restore_organization_user)
        .put("/organizations/:org_uuid/users/revoke-self", revoke_self)
        .get("/organizations/:org_uuid/groups", get_groups)
        .get("/organizations/:org_uuid/groups/details", get_groups)
        .post("/organizations/:org_uuid/groups/:group_id", put_group)
        .post("/organizations/:org_uuid/groups", post_groups)
        .put("/organizations/:org_uuid/groups/:group_id", put_group)
        .get("/organizations/:org_uuid/groups/:group_id/details", get_group_details)
        .post("/organizations/:org_uuid/groups/:group_id/delete", delete_group)
        .delete("/organizations/:org_uuid/groups/:group_id", delete_group)
        .delete("/organizations/:org_uuid/groups", bulk_delete_groups)
        .get("/organizations/:org_uuid/groups/:group_id", get_group)
        .get("/organizations/:org_uuid/groups/:group_id/users", get_group_users)
        .put("/organizations/:org_uuid/groups/:group_id/users", put_group_users)
        .get("/organizations/:org_uuid/users/:user_id/groups", get_user_groups)
        .post("/organizations/:org_uuid/users/:user_id/groups", put_user_groups)
        .put("/organizations/:org_uuid/users/:user_id/groups", put_user_groups)
        .post("/organizations/:org_uuid/groups/:group_id/delete-user/:user_id", delete_group_user)
        .delete("/organizations/:org_uuid/groups/:group_id/users/:user_id", delete_group_user)
        .delete("/organizations/:org_uuid/groups/:group_id/user/:user_id", delete_group_user)
        .get("/organizations/:org_uuid/public-key", get_organization_public_key)
        // Renamed to public-key upstream, kept for older clients.
        .get("/organizations/:org_uuid/keys", get_organization_public_key)
        .put("/organizations/:org_uuid/users/:user_id/reset-password", put_reset_password)
        .put("/organizations/:org_uuid/users/:user_id/recover-account", put_recover_account)
        .get("/organizations/:org_uuid/users/keys/pending-v2-upgrades", get_pending_v2_upgrades)
        .post("/organizations/:org_uuid/users/keys/v2-upgrades", post_v2_upgrades)
        .get("/organizations/:org_uuid/private-key", get_organization_private_key)
        .get("/organizations/:org_uuid/users/:user_id/reset-password-details", get_reset_password_details)
        .put("/organizations/:org_uuid/users/:user_id/reset-password-enrollment", put_reset_password_enrollment)
        .get("/organizations/:org_uuid/export", get_org_export)
        .post("/organizations/:org_uuid/api-key", api_key)
        .post("/organizations/:org_uuid/rotate-api-key", rotate_api_key)
        .get("/organizations/:org_uuid/billing/vnext/warnings", get_billing_warnings)
        .get("/organizations/:org_uuid/billing/vnext/self-host/metadata", get_self_host_billing_metadata)
}

/// The org-scoped header extractors authorize against one organization id; handlers that take the
/// org id from their own `Path` must act on that same organization (CVE-2025-24365).
fn check_org_id(org_uuid: Uuid, headers_org_id: Uuid) -> Result<()> {
    if org_uuid != headers_org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    Ok(())
}

/// Reject any collection id that doesn't belong to `org_uuid` (CVE-2024-56335).
async fn validate_org_collections(conn: &Conn, org_uuid: Uuid, ids: impl IntoIterator<Item = Uuid>) -> Result<()> {
    let org_collections: HashSet<Uuid> = Collection::find_by_organization(conn, org_uuid).await?.into_iter().map(|c| c.uuid).collect();
    for id in ids {
        if !org_collections.contains(&id) {
            err!("Invalid collection", format!("Collection {id} does not belong to organization {org_uuid}!"));
        }
    }
    Ok(())
}

/// Reject any group id that doesn't belong to `org_uuid`.
async fn validate_org_groups(conn: &Conn, org_uuid: Uuid, ids: impl IntoIterator<Item = Uuid>) -> Result<()> {
    let org_groups: HashSet<Uuid> = Group::find_by_organization(conn, org_uuid).await?.into_iter().map(|g| g.uuid).collect();
    for id in ids {
        if !org_groups.contains(&id) {
            err!("Invalid group", format!("Group {id} does not belong to organization {org_uuid}!"));
        }
    }
    Ok(())
}

/// Reject any member (user) id without a membership in `org_uuid` (CVE-2024-56335).
async fn validate_org_members(conn: &Conn, org_uuid: Uuid, ids: impl IntoIterator<Item = Uuid>) -> Result<()> {
    let org_members: HashSet<Uuid> = UserOrganization::find_by_org(conn, org_uuid).await?.into_iter().map(|m| m.user_uuid).collect();
    for id in ids {
        if !org_members.contains(&id) {
            err!("Invalid member", format!("Member {id} does not belong to organization {org_uuid}!"));
        }
    }
    Ok(())
}

#[allow(unused_variables)]
async fn get_billing_warnings(Path(org_uuid): Path<Uuid>, _headers: Headers) -> Json<Value> {
    // Prevent a 404 error, which also causes Javascript errors in newer web-vault clients.
    Json(json!({
        "freeTrial": null,
        "inactiveSubscription": null,
        "resellerRenewal": null,
        "taxId": null,
    }))
}

/// The members page reads this one, and fails to load without it.
async fn get_self_host_billing_metadata(Path(_org_uuid): Path<Uuid>, _headers: Headers) -> Json<Value> {
    Json(json!({
        "isOnSecretsManagerStandalone": false,
        "organizationOccupiedSeats": 0,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgData {
    billing_email: String,
    collection_name: String,
    key: String,
    name: String,
    keys: Option<OrgKeyData>,
    // #[serde(rename = "PlanType")]
    // _PlanType: NumberOrString, // Ignored, always use the same plan
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct OrganizationUpdateData {
    billing_email: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewCollectionData {
    name: String,
    groups: Vec<NewCollectionObjectData>,
    users: Vec<NewCollectionObjectData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewCollectionObjectData {
    hide_passwords: bool,
    id: Uuid,
    read_only: bool,
    #[serde(default)]
    manage: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgKeyData {
    encrypted_private_key: String,
    public_key: String,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct OrgBulkIds {
    ids: Vec<Uuid>,
}

async fn create_organization(conn: AutoTxn, headers: Headers, data: Json<OrgData>) -> Result<Json<Value>> {
    if !CONFIG.is_org_creation_allowed(&headers.user.email) {
        err!("User not allowed to create organizations")
    }

    if OrganizationPolicy::is_applicable_to_user(&conn, headers.user.uuid, OrgPolicyType::SingleOrg, None).await? {
        err!(
            "You may not create an organization. You belong to an organization which has a policy that prohibits you from being a member of any other organization."
        )
    }

    let data: OrgData = data.0;
    let (private_key, public_key) = match data.keys {
        Some(keys) => (Some(keys.encrypted_private_key), Some(keys.public_key)),
        None => (None, None),
    };

    let org = Organization::new(data.name, data.billing_email, private_key, public_key);
    let mut user_org = UserOrganization::new(headers.user.uuid, org.uuid);
    let collection = Collection::new(org.uuid, data.collection_name);

    user_org.akey = data.key;
    user_org.access_all = true;
    user_org.atype = UserOrgType::Owner;
    user_org.status = UserOrgStatus::Confirmed;

    org.save(&conn).await?;
    user_org.save(&conn).await?;
    collection.save(&conn).await?;

    conn.commit().await?;

    Ok(Json(org.to_json()))
}

async fn delete_organization(Path(org_uuid): Path<Uuid>, headers: OrgOwnerHeaders, data: Json<PasswordData>) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let data: PasswordData = data.0;

    headers.user.check_valid_password_data(&data)?;
    let conn = DB.get().await.ise()?;

    match Organization::get(&conn, org_uuid).await? {
        None => err!("Organization not found"),
        Some(org) => org.delete(&conn).await?.remove().await,
    }
    Ok(())
}

async fn leave_organization(Path(org_uuid): Path<Uuid>, headers: Headers) -> Result<()> {
    let conn = DB.get().await.ise()?;

    match UserOrganization::get(&conn, headers.user.uuid, org_uuid).await? {
        None => err!("User not part of organization"),
        Some(user_org) => {
            if user_org.is_active_owner() && UserOrganization::count_confirmed_by_org_and_type(&conn, org_uuid, UserOrgType::Owner).await? <= 1 {
                err!("The last owner can't leave")
            }

            log_event(EventType::OrganizationUserRemoved, user_org.user_uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn)
                .await?;

            user_org.delete(&conn).await
        }
    }
}

async fn get_organization(Path(org_uuid): Path<Uuid>, headers: OrgOwnerHeaders) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;

    match Organization::get(&conn, org_uuid).await? {
        Some(organization) => Ok(Json(organization.to_json())),
        None => err!("Can't find organization details"),
    }
}

async fn post_organization(Path(org_uuid): Path<Uuid>, headers: OrgOwnerHeaders, data: Json<OrganizationUpdateData>) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;

    let data: OrganizationUpdateData = data.0;

    let mut org = match Organization::get(&conn, org_uuid).await? {
        Some(organization) => organization,
        None => err!("Can't find organization details"),
    };

    org.name = data.name;
    org.billing_email = data.billing_email;

    org.save(&conn).await?;

    log_event(EventType::OrganizationUpdated, org_uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn).await?;

    Ok(Json(org.to_json()))
}

async fn get_user_collections(headers: Headers) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;

    Ok(Json(json!({
        "data":
            Collection::find_by_user(&conn, headers.user.uuid, false).await?
            .iter()
            .map(Collection::to_json)
            .collect::<Value>(),
        "object": "list",
        "continuationToken": null,
    })))
}

// The identifier is the org's uuid, as that's the only identifier we hand out.
async fn get_auto_enroll_status(Path(identifier): Path<String>, headers: Headers) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;

    let reset_password_enabled = match identifier.parse::<Uuid>() {
        Ok(org_uuid) => {
            if UserOrganization::get(&conn, headers.user.uuid, org_uuid).await?.is_none() {
                return Err(Error::NotFound);
            }
            OrganizationPolicy::org_is_reset_password_auto_enroll(&conn, org_uuid).await?
        }
        Err(_) => false,
    };

    Ok(Json(json!({
        "object": "organizationAutoEnrollStatus",
        "id": identifier,
        "identifier": identifier,
        "resetPasswordEnabled": reset_password_enabled,
    })))
}

async fn get_org_collections(Path(org_uuid): Path<Uuid>, headers: ManagerHeadersLoose) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;

    Ok(Json(json!({
        "data": _get_org_collections(&conn, org_uuid).await?,
        "object": "list",
        "continuationToken": null,
    })))
}

async fn get_org_collections_details(Path(org_uuid): Path<Uuid>, headers: ManagerHeadersLoose) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let mut data = Vec::new();
    let conn = DB.get().await.ise()?;

    let user_org = match UserOrganization::get(&conn, headers.user.uuid, org_uuid).await? {
        Some(u) => u,
        None => err!("User is not part of organization"),
    };

    let coll_users = CollectionUser::find_by_organization(&conn, org_uuid).await?;

    let coll_groups = if CONFIG.advanced.org_groups_enabled {
        CollectionGroup::find_by_organization(&conn, org_uuid).await?
    } else {
        // The Bitwarden clients seem to call this API regardless of whether groups are enabled,
        // so just act as if there are no groups.
        Vec::new()
    };

    let own_groups: HashSet<Uuid> = GroupUser::find_by_user(&conn, headers.user.uuid, org_uuid).await?.into_iter().map(|x| x.group_uuid).collect();

    for col in Collection::find_by_organization(&conn, org_uuid).await? {
        let col_groups: Vec<_> = coll_groups.iter().filter(|x| x.collection_uuid == col.uuid).collect();
        let groups: Vec<Value> = col_groups.iter().map(|x| SelectionReadOnly::to_collection_group_details_read_only(x).to_json()).collect();

        // Remember `user_uuid` is swapped here with the `user_org.uuid` with a join during the `CollectionUser::find_by_organization` call.
        let col_users: Vec<_> = coll_users.iter().filter(|x| x.collection_uuid == col.uuid).collect();
        let users: Vec<Value> = col_users.iter().map(|x| SelectionReadOnly::to_collection_user_details_read_only(x).to_json()).collect();

        // What the current user was given, by themselves or through a group: (read only, hide passwords, manage)
        let own = col_users.iter().filter(|x| x.user_uuid == user_org.user_uuid).map(|x| (x.read_only, x.hide_passwords, x.manage));
        let of_groups = col_groups.iter().filter(|x| own_groups.contains(&x.group_uuid)).map(|x| (x.read_only, x.hide_passwords, x.manage));
        let access = own.chain(of_groups).reduce(|a, b| (a.0 && b.0, a.1 && b.1, a.2 || b.2));
        let (read_only, hide_passwords, manage) = access.unwrap_or_default();

        let mut json_object = col.to_json();
        json_object["assigned"] = json!(access.is_some() || user_org.access_all);
        json_object["readOnly"] = json!(read_only);
        json_object["hidePasswords"] = json!(hide_passwords);
        json_object["manage"] = json!(manage);
        json_object["unmanaged"] = json!(!col_users.iter().any(|x| x.manage) && !col_groups.iter().any(|x| x.manage));
        json_object["users"] = json!(users);
        json_object["groups"] = json!(groups);
        json_object["object"] = json!("collectionAccessDetails");
        data.push(json_object)
    }

    Ok(Json(json!({
        "data": data,
        "object": "list",
        "continuationToken": null,
    })))
}

async fn _get_org_collections(conn: &Conn, org_uuid: Uuid) -> Result<Value> {
    Ok(Collection::find_by_organization(conn, org_uuid).await?.iter().map(Collection::to_json).collect::<Value>())
}

async fn post_organization_collections(
    conn: AutoTxn,
    Path(org_uuid): Path<Uuid>,
    headers: ManagerHeadersLoose,
    data: Json<NewCollectionData>,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let data: NewCollectionData = data.0;
    validate_org_groups(&conn, org_uuid, data.groups.iter().map(|g| g.id)).await?;

    let org = match Organization::get(&conn, org_uuid).await? {
        Some(organization) => organization,
        None => err!("Can't find organization details"),
    };

    let collection = Collection::new(org.uuid, data.name);
    collection.save(&conn).await?;

    log_event(EventType::CollectionCreated, collection.uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn).await?;

    for group in data.groups {
        CollectionGroup::new(collection.uuid, group.id, group.read_only, group.hide_passwords, group.manage).save(&conn).await?;
    }

    //TODO: N+1 query
    for user in data.users {
        let org_user = match UserOrganization::get(&conn, user.id, org.uuid).await? {
            Some(u) => u,
            None => err!("User is not part of organization"),
        };

        if org_user.access_all {
            continue;
        }

        CollectionUser {
            user_uuid: org_user.user_uuid,
            collection_uuid: collection.uuid,
            read_only: user.read_only,
            hide_passwords: user.hide_passwords,
            manage: user.manage,
        }
        .save(&conn)
        .await?;
    }

    conn.commit().await?;

    Ok(Json(collection.to_json()))
}

#[derive(Deserialize)]
struct OrgColId {
    org_uuid: Uuid,
    col_id: Uuid,
}

#[derive(Deserialize)]
struct OrgUserId {
    org_uuid: Uuid,
    user_id: Uuid,
}

#[derive(Deserialize)]
struct OrgColUserId {
    org_uuid: Uuid,
    col_id: Uuid,
    user_id: Uuid,
}

async fn post_organization_collection_update(
    conn: AutoTxn,
    Path(OrgColId {
        org_uuid,
        col_id,
    }): Path<OrgColId>,
    headers: ManagerHeaders,
    data: Json<NewCollectionData>,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let data: NewCollectionData = data.0;
    validate_org_groups(&conn, org_uuid, data.groups.iter().map(|g| g.id)).await?;

    let org = match Organization::get(&conn, org_uuid).await? {
        Some(organization) => organization,
        None => err!("Can't find organization details"),
    };

    let mut collection = match Collection::get_for_org(&conn, org.uuid, col_id).await? {
        Some(collection) => collection,
        None => err!("Collection not found"),
    };

    collection.name = data.name;
    collection.save(&conn).await?;

    log_event(EventType::CollectionUpdated, collection.uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn).await?;

    CollectionGroup::delete_all_by_collection(&conn, col_id).await?;

    for group in data.groups {
        CollectionGroup::new(col_id, group.id, group.read_only, group.hide_passwords, group.manage).save(&conn).await?;
    }

    CollectionUser::delete_all_by_collection(&conn, col_id).await?;

    for user in data.users {
        //todo
        let org_user = match UserOrganization::get(&conn, user.id, org_uuid).await? {
            Some(u) => u,
            None => err!("User is not part of organization"),
        };

        if org_user.access_all {
            continue;
        }

        CollectionUser {
            user_uuid: org_user.user_uuid,
            collection_uuid: collection.uuid,
            read_only: user.read_only,
            hide_passwords: user.hide_passwords,
            manage: user.manage,
        }
        .save(&conn)
        .await?;
    }

    conn.commit().await?;

    Ok(Json(collection.to_json()))
}

async fn delete_organization_collection_user(
    Path(OrgColUserId {
        org_uuid,
        col_id,
        user_id,
    }): Path<OrgColUserId>,
    headers: OrgAdminHeaders,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;

    let collection = match Collection::get(&conn, col_id).await? {
        None => err!("Collection not found"),
        Some(collection) => {
            if collection.organization_uuid == org_uuid {
                collection
            } else {
                err!("Collection and Organization id do not match")
            }
        }
    };

    match UserOrganization::get(&conn, user_id, org_uuid).await? {
        None => err!("User not found in organization"),
        Some(user_org) => match CollectionUser::find_by_collection_and_user(&conn, collection.uuid, user_org.user_uuid).await? {
            None => err!("User not assigned to collection"),
            Some(col_user) => col_user.delete(&conn).await,
        },
    }
}

async fn _delete_organization_collection(org_uuid: Uuid, col_id: Uuid, headers: &ManagerHeaders, conn: &Conn) -> Result<()> {
    match Collection::get(conn, col_id).await? {
        None => err!("Collection not found"),
        Some(collection) => {
            if collection.organization_uuid == org_uuid {
                log_event(EventType::CollectionDeleted, collection.uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, conn)
                    .await?;
                collection.delete(conn).await?;
            } else {
                err!("Collection and Organization id do not match")
            }
        }
    }
    Ok(())
}

async fn delete_organization_collection(
    Path(OrgColId {
        org_uuid,
        col_id,
    }): Path<OrgColId>,
    headers: ManagerHeaders,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;
    _delete_organization_collection(org_uuid, col_id, &headers, &conn).await
}

async fn post_organization_collection_delete(
    Path(OrgColId {
        org_uuid,
        col_id,
    }): Path<OrgColId>,
    headers: ManagerHeaders,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;
    _delete_organization_collection(org_uuid, col_id, &headers, &conn).await
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct BulkCollectionIds {
    ids: Vec<Uuid>,
    organization_id: Uuid,
}

async fn bulk_delete_organization_collections(Path(org_uuid): Path<Uuid>, headers: ManagerHeadersLoose, data: Json<BulkCollectionIds>) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let data: BulkCollectionIds = data.0;
    if org_uuid != data.organization_id {
        err!("OrganizationId mismatch");
    }
    let conn = DB.get().await.ise()?;

    let collections = data.ids;

    let headers = ManagerHeaders::from_loose(headers, &collections, &conn).await?;

    for col_id in collections {
        _delete_organization_collection(org_uuid, col_id, &headers, &conn).await?
    }
    Ok(())
}

async fn get_org_collection_detail(
    Path(OrgColId {
        org_uuid,
        col_id,
    }): Path<OrgColId>,
    headers: ManagerHeaders,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;

    match Collection::find_by_uuid_and_user(&conn, col_id, headers.user.uuid).await? {
        None => err!("Collection not found"),
        Some(collection) => {
            if collection.organization_uuid != org_uuid {
                err!("Collection is not owned by organization")
            }

            let user_org = match UserOrganization::get(&conn, headers.user.uuid, org_uuid).await? {
                Some(u) => u,
                None => err!("User is not part of organization"),
            };

            let groups: Vec<Value> = if CONFIG.advanced.org_groups_enabled {
                CollectionGroup::find_by_collection(&conn, collection.uuid)
                    .await?
                    .iter()
                    .map(|collection_group| SelectionReadOnly::to_collection_group_details_read_only(collection_group).to_json())
                    .collect()
            } else {
                // The Bitwarden clients seem to call this API regardless of whether groups are enabled,
                // so just act as if there are no groups.
                Vec::with_capacity(0)
            };

            let mut assigned = false;
            let users: Vec<Value> = CollectionUser::find_by_organization(&conn, collection.uuid)
                .await?
                .iter()
                .map(|collection_user| {
                    if collection_user.user_uuid == user_org.user_uuid {
                        assigned = true;
                    }
                    SelectionReadOnly::to_collection_user_details_read_only(collection_user).to_json()
                })
                .collect();

            if user_org.access_all {
                assigned = true;
            }

            let mut json_object = collection.to_json();
            json_object["assigned"] = json!(assigned);
            json_object["users"] = json!(users);
            json_object["groups"] = json!(groups);
            json_object["object"] = json!("collectionAccessDetails");

            Ok(Json(json_object))
        }
    }
}

async fn get_collection_users(
    Path(OrgColId {
        org_uuid,
        col_id,
    }): Path<OrgColId>,
    headers: ManagerHeaders,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    // Get org and collection, check that collection is from org
    let conn = DB.get().await.ise()?;

    let collection = match Collection::find_by_uuid_and_org(&conn, col_id, org_uuid).await? {
        None => err!("Collection not found in Organization"),
        Some(collection) => collection,
    };

    let mut user_list = Vec::new();
    //TODO: N+1 query
    for col_user in CollectionUser::find_by_collection(&conn, collection.uuid).await? {
        let Some(uo) = UserOrganization::get(&conn, col_user.user_uuid, org_uuid).await? else {
            continue;
        };
        user_list.push(uo.to_json_user_access_restrictions(&col_user));
    }

    Ok(Json(json!(user_list)))
}

async fn put_collection_users(
    conn: AutoTxn,
    Path(OrgColId {
        org_uuid,
        col_id,
    }): Path<OrgColId>,
    headers: ManagerHeaders,
    data: Json<Vec<CollectionData>>,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    // Get org and collection, check that collection is from org
    if Collection::find_by_uuid_and_org(&conn, col_id, org_uuid).await?.is_none() {
        err!("Collection not found in Organization")
    }

    // Delete all the user-collections
    CollectionUser::delete_all_by_collection(&conn, col_id).await?;

    // And then add all the received ones (except if the user has access_all)
    for d in data.iter() {
        let user = match UserOrganization::get(&conn, d.id, org_uuid).await? {
            Some(u) => u,
            None => err!("User is not part of organization"),
        };

        if user.access_all {
            continue;
        }

        CollectionUser {
            user_uuid: user.user_uuid,
            collection_uuid: col_id,
            read_only: d.read_only,
            hide_passwords: d.hide_passwords,
            manage: d.manage,
        }
        .save(&conn)
        .await?;
    }

    conn.commit().await?;

    Ok(())
}

#[derive(Deserialize)]
struct OrgIdData {
    #[serde(rename = "organizationId")]
    organization_id: Uuid,
}

async fn get_org_details(Query(data): Query<OrgIdData>, headers: Headers) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;

    Ok(Json(json_list(_get_org_details(data.organization_id, headers.user.uuid, &conn).await?)))
}

async fn _get_org_details(org_uuid: Uuid, user_uuid: Uuid, conn: &Conn) -> Result<Vec<Value>> {
    Ok(FullCipher::find_by_org(conn, user_uuid, org_uuid).await?.iter().map(|x| x.to_json(false)).collect())
}

/// What the member can use in the organization: the ciphers of their collections and, for those with
/// full access, the ones in no collection.
async fn get_assigned_org_details(Query(data): Query<OrgIdData>, headers: Headers) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;
    let member = UserOrganization::get(&conn, headers.user.uuid, data.organization_id).await?;
    if member.is_none_or(|m| !m.has_status(UserOrgStatus::Confirmed)) {
        return Err(Error::NotFound);
    }
    let ciphers = FullCipher::find_by_org(&conn, headers.user.uuid, data.organization_id).await?;

    Ok(Json(json_list(ciphers.iter().map(|x| x.to_json(true)).collect())))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BulkCollectionAccessData {
    collection_ids: HashSet<Uuid>,
    #[serde(default)]
    groups: Vec<NewCollectionObjectData>,
    #[serde(default)]
    users: Vec<NewCollectionObjectData>,
}

/// Gives groups and members access to several collections at once, on top of the access others have.
async fn post_bulk_collection_access(
    conn: AutoTxn,
    Path(org_uuid): Path<Uuid>,
    headers: ManagerHeadersLoose,
    data: Json<BulkCollectionAccessData>,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let data = data.0;
    if data.collection_ids.is_empty() {
        err!("No collections were given")
    }
    let collections: Vec<Uuid> = data.collection_ids.into_iter().collect();
    let headers = ManagerHeaders::from_loose(headers, &collections, &conn).await?;
    validate_org_groups(&conn, org_uuid, data.groups.iter().map(|g| g.id)).await?;

    let mut users = Vec::with_capacity(data.users.len());
    for user in data.users {
        match UserOrganization::get(&conn, user.id, org_uuid).await? {
            Some(member) if member.access_all => {}
            Some(_) => users.push(user),
            None => err!("User is not part of organization"),
        }
    }

    for collection_uuid in collections {
        for group in &data.groups {
            CollectionGroup::new(collection_uuid, group.id, group.read_only, group.hide_passwords, group.manage).save(&conn).await?;
        }
        for user in &users {
            CollectionUser {
                user_uuid: user.id,
                collection_uuid,
                read_only: user.read_only,
                hide_passwords: user.hide_passwords,
                manage: user.manage,
            }
            .save(&conn)
            .await?;
        }
        log_event(EventType::CollectionUpdated, collection_uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn).await?;
    }

    conn.commit().await?;
    Ok(())
}

/// The member list any member may see, as opposed to the management view of [`get_org_users`].
async fn get_org_users_mini_details(Path(org_uuid): Path<Uuid>, headers: OrgHeaders) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;

    let mut users_json = Vec::new();
    for member in UserOrganization::find_by_org(&conn, org_uuid).await? {
        let user = User::get(&conn, member.user_uuid).await?.ok_or(Error::NotFound)?;
        users_json.push(json!({
            "id": member.user_uuid,
            "userId": member.user_uuid,
            "type": member.type_manager_as_custom(),
            "status": member.status() as i32,
            "name": user.name,
            "email": user.email,
            "object": "organizationUserUserMiniDetails",
        }));
    }

    Ok(Json(json!({
        "data": users_json,
        "object": "list",
        "continuationToken": null,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetOrgUserData {
    include_collections: Option<bool>,
    include_groups: Option<bool>,
}

async fn get_org_users(Query(data): Query<GetOrgUserData>, Path(org_uuid): Path<Uuid>, headers: ManagerHeadersLoose) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;

    let (include_collections, include_groups) = (data.include_collections.unwrap_or(false), data.include_groups.unwrap_or(false));
    Ok(Json(json_list(UserOrganization::list_json_user_details(&conn, org_uuid, include_collections, include_groups).await?)))
}

async fn post_org_keys(Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<OrgKeyData>) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let data: OrgKeyData = data.0;
    let conn = DB.get().await.ise()?;

    let mut org = match Organization::get(&conn, org_uuid).await? {
        Some(organization) => {
            if organization.private_key.is_some() && organization.public_key.is_some() {
                err!("Organization Keys already exist")
            }
            organization
        }
        None => err!("Can't find organization details"),
    };

    org.private_key = Some(data.encrypted_private_key);
    org.public_key = Some(data.public_key);

    org.save(&conn).await?;

    Ok(Json(json!({
        "object": "organizationKeys",
        "publicKey": org.public_key,
        "privateKey": org.private_key,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectionData {
    id: Uuid,
    read_only: bool,
    hide_passwords: bool,
    #[serde(default)]
    manage: bool,
}

#[serde_as]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteData {
    emails: Vec<String>,
    groups: Vec<Uuid>,
    #[serde(deserialize_with = "crate::db::deserialize_membership_type")]
    r#type: UserOrgType,
    collections: Option<Vec<CollectionData>>,
    access_all: Option<bool>,
}

async fn send_invite(conn: AutoTxn, Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<InviteData>) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let data: InviteData = data.0;

    if data.r#type != UserOrgType::User && headers.org_user_type != UserOrgType::Owner {
        err!("Only Owners can invite Managers, Admins or Owners")
    }

    // Validate up front so a bad id can't leave a half-processed invite batch behind.
    validate_org_collections(&conn, org_uuid, data.collections.iter().flatten().map(|c| c.id)).await?;
    validate_org_groups(&conn, org_uuid, data.groups.iter().copied()).await?;

    for email in data.emails.iter() {
        let email = email.to_lowercase();
        let mut user_org_status = UserOrgStatus::Invited;
        let user = match User::find_by_email(&conn, &email).await? {
            None => {
                if !CONFIG.settings.invitations_allowed {
                    err!(format!("User does not exist: {email}"))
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
            Some(user) => {
                if UserOrganization::get(&conn, user.uuid, org_uuid).await?.is_some() {
                    err!(format!("User already in organization: {email}"))
                } else {
                    // automatically accept existing users if mail is disabled
                    if !CONFIG.mail_enabled() && !user.password_hash.is_empty() {
                        user_org_status = UserOrgStatus::Accepted;
                    }
                    user
                }
            }
        };

        let mut new_user = UserOrganization::new(user.uuid, org_uuid);
        let access_all = data.access_all.unwrap_or(false);
        new_user.access_all = access_all;
        new_user.atype = data.r#type;
        new_user.status = user_org_status;

        // If no accessAll, add the collections received
        if !access_all {
            for col in data.collections.iter().flatten() {
                match Collection::find_by_uuid_and_org(&conn, col.id, org_uuid).await? {
                    None => err!("Collection not found in Organization"),
                    Some(collection) => {
                        CollectionUser {
                            user_uuid: user.uuid,
                            collection_uuid: collection.uuid,
                            read_only: col.read_only,
                            hide_passwords: col.hide_passwords,
                            manage: col.manage,
                        }
                        .save(&conn)
                        .await?;
                    }
                }
            }
        }

        new_user.save(&conn).await?;

        for group in &data.groups {
            let group_entry = GroupUser::new(*group, user.uuid);
            group_entry.save(&conn).await?;
        }

        log_event(EventType::OrganizationUserInvited, new_user.user_uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn)
            .await?;

        if CONFIG.mail_enabled() {
            let org_name = match Organization::get(&conn, org_uuid).await? {
                Some(org) => org.name,
                None => err!("Error looking up organization"),
            };

            mail::send_invite(&user, Some(org_uuid), &org_name, Some(headers.user.email.clone())).await?;
        }
    }

    conn.commit().await?;

    Ok(())
}

async fn bulk_reinvite_user(Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<OrgBulkIds>) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let data: OrgBulkIds = data.0;
    let conn = DB.get().await.ise()?;

    let mut bulk_response = Vec::new();
    for org_user_id in data.ids {
        let err_msg = match _reinvite_user(org_uuid, org_user_id, &headers.user.email, &conn).await {
            Ok(_) => String::new(),
            Err(e) => format!("{e:?}"),
        };

        bulk_response.push(json!(
            {
                "object": "OrganizationBulkConfirmResponseModel",
                "id": org_user_id,
                "error": err_msg
            }
        ))
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

async fn reinvite_user(
    Path(OrgUserId {
        org_uuid,
        user_id,
    }): Path<OrgUserId>,
    headers: OrgAdminHeaders,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;
    _reinvite_user(org_uuid, user_id, &headers.user.email, &conn).await
}

async fn _reinvite_user(org_uuid: Uuid, user_id: Uuid, invited_by_email: &str, conn: &Conn) -> Result<()> {
    if !CONFIG.settings.invitations_allowed {
        err!("Invitations are not allowed.")
    }

    if !CONFIG.mail_enabled() {
        err!("SMTP is not configured.")
    }

    let user_org = match UserOrganization::get(conn, user_id, org_uuid).await? {
        Some(user_org) => user_org,
        None => err!("The user hasn't been invited to the organization."),
    };

    if user_org.status() != UserOrgStatus::Invited {
        err!("The user is already accepted or confirmed to the organization")
    }

    let user = match User::get(conn, user_org.user_uuid).await? {
        Some(user) => user,
        None => err!("User not found."),
    };

    let org_name = match Organization::get(conn, org_uuid).await? {
        Some(org) => org.name,
        None => err!("Error looking up organization."),
    };

    if CONFIG.mail_enabled() {
        mail::send_invite(&user, Some(org_uuid), &org_name, Some(invited_by_email.to_string())).await?;
    } else {
        let invitation = Invitation::new(&user.email);
        invitation.save(conn).await?;
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcceptData {
    token: String,
    reset_password_key: Option<String>,
}

async fn accept_invite(
    Path(OrgUserId {
        org_uuid,
        user_id,
    }): Path<OrgUserId>,
    headers: Headers,
    data: Json<AcceptData>,
) -> Result<()> {
    // The web-vault passes org_uuid and org_user_id in the URL, but we are just reading them from the JWT instead.
    // An invitation to the server itself has no organization, and the nil id in its link.
    let data: AcceptData = data.0;
    let claims = decode_invite(&data.token)?;
    if claims.email.to_lowercase() != headers.user.email.to_lowercase() {
        err!("Invitation was issued to a different account", "Claim does not match the user")
    }
    let conn = DB.get().await.ise()?;

    match User::find_by_email(&conn, &claims.email).await? {
        Some(_) => {
            Invitation::take(&conn, &claims.email).await?;

            if claims.sub != user_id || claims.org_uuid.unwrap_or_default() != org_uuid {
                err!("Mismatch between URL and token");
            }

            if let (user_id, Some(org_uuid)) = (claims.sub, claims.org_uuid) {
                let mut user_org = match UserOrganization::get(&conn, user_id, org_uuid).await? {
                    Some(user_org) => user_org,
                    None => err!("Error accepting the invitation"),
                };

                if user_org.status() != UserOrgStatus::Invited {
                    err!("User already accepted the invitation")
                }

                let master_password_required = OrganizationPolicy::org_is_reset_password_auto_enroll(&conn, org_uuid).await?;
                if data.reset_password_key.is_none() && master_password_required {
                    err!("Reset password key is required, but not provided.");
                }

                // This check is also done at accept_invite(), _confirm_invite, _activate_user(), edit_user(), admin::update_user_org_type
                // It returns different error messages per function.
                if user_org.atype < UserOrgType::Admin {
                    match OrganizationPolicy::is_user_allowed(&conn, user_org.user_uuid, org_uuid, false).await? {
                        Ok(_) => {}
                        Err(OrgPolicyErr::TwoFactorMissing) => {
                            err!("You cannot join this organization until you enable two-step login on your user account");
                        }
                        Err(OrgPolicyErr::SingleOrgEnforced) => {
                            err!("You cannot join this organization because you are a member of an organization which forbids it");
                        }
                    }
                }

                user_org.status = UserOrgStatus::Accepted;

                if master_password_required {
                    user_org.reset_password_key = data.reset_password_key;
                    user_org.v2_upgrade_token = None;
                }

                user_org.save(&conn).await?;
            }
        }
        None => err!("Invited user not found"),
    }

    if CONFIG.mail_enabled() {
        let mut org_name = CONFIG.settings.invitation_org_name.clone();
        if let Some(org_uuid) = claims.org_uuid {
            org_name = match Organization::get(&conn, org_uuid).await? {
                Some(org) => org.name,
                None => err!("Organization not found."),
            };
        };
        if let Some(invited_by_email) = &claims.invited_by_email {
            // User was invited to an organization, so they must be confirmed manually after acceptance
            mail::send_invite_accepted(&claims.email, invited_by_email, &org_name).await?;
        } else {
            // User was invited from /admin, so they are automatically confirmed
            mail::send_invite_confirmed(&claims.email, &org_name).await?;
        }
    }

    Ok(())
}

async fn bulk_confirm_invite(Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<Value>) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let data = convert_json_key_lcase_first(data.0);
    let conn = DB.get().await.ise()?;

    let mut bulk_response = Vec::new();
    match data["keys"].as_array() {
        Some(keys) => {
            for invite in keys {
                let Ok(user_id) = Uuid::from_str(invite["id"].as_str().unwrap_or_default()) else {
                    err!("Malformed invite ID");
                };
                let user_key = invite["key"].as_str().unwrap_or_default();
                let err_msg = match _confirm_invite(org_uuid, user_id, user_key, &headers, &conn).await {
                    Ok(_) => String::new(),
                    Err(e @ axol::Error::Internal(_)) => return Err(e),
                    Err(e) => format!("{e:?}"),
                };

                bulk_response.push(json!(
                    {
                        "object": "OrganizationBulkConfirmResponseModel",
                        "id": user_id,
                        "error": err_msg
                    }
                ));
            }
        }
        None => error!("No keys to confirm"),
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

async fn confirm_invite(
    Path(OrgUserId {
        org_uuid,
        user_id,
    }): Path<OrgUserId>,
    headers: OrgAdminHeaders,
    data: Json<Value>,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let data = convert_json_key_lcase_first(data.0);
    let user_key = data["key"].as_str().unwrap_or_default();
    let conn = DB.get().await.ise()?;
    _confirm_invite(org_uuid, user_id, user_key, &headers, &conn).await
}

async fn _confirm_invite(org_uuid: Uuid, user_id: Uuid, key: &str, headers: &OrgAdminHeaders, conn: &Conn) -> Result<()> {
    if key.is_empty() {
        err!("Key or UserId is not set, unable to process request");
    }

    let mut user_to_confirm = match UserOrganization::get(conn, user_id, org_uuid).await? {
        Some(user) => user,
        None => err!("The specified user isn't a member of the organization"),
    };

    if user_to_confirm.atype != UserOrgType::User && headers.org_user_type != UserOrgType::Owner {
        err!("Only Owners can confirm Managers, Admins or Owners")
    }

    if user_to_confirm.status() != UserOrgStatus::Accepted {
        err!("User in invalid state")
    }

    // This check is also done at accept_invite(), _confirm_invite, _activate_user(), edit_user(), admin::update_user_org_type
    // It returns different error messages per function.
    if user_to_confirm.atype < UserOrgType::Admin {
        match OrganizationPolicy::is_user_allowed(conn, user_to_confirm.user_uuid, org_uuid, true).await? {
            Ok(_) => {}
            Err(OrgPolicyErr::TwoFactorMissing) => {
                err!("You cannot confirm this user because it has no two-step login method activated");
            }
            Err(OrgPolicyErr::SingleOrgEnforced) => {
                err!("You cannot confirm this user because it is a member of an organization which forbids it");
            }
        }
    }

    user_to_confirm.status = UserOrgStatus::Confirmed;
    user_to_confirm.akey = key.to_string();

    log_event(EventType::OrganizationUserConfirmed, user_to_confirm.user_uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, conn)
        .await?;

    if CONFIG.mail_enabled() {
        let org_name = match Organization::get(conn, org_uuid).await? {
            Some(org) => org.name,
            None => err!("Error looking up organization."),
        };
        let address = match User::get(conn, user_to_confirm.user_uuid).await? {
            Some(user) => user.email,
            None => err!("Error looking up user."),
        };
        mail::send_invite_confirmed(&address, &org_name).await?;
    }

    user_to_confirm.save(conn).await?;

    if let Some(user) = User::get(conn, user_to_confirm.user_uuid).await? {
        ws_users().send_user_update(UpdateType::SyncOrgKeys, conn, &user).await?;
    }

    Ok(())
}

async fn get_user(
    Path(OrgUserId {
        org_uuid,
        user_id,
    }): Path<OrgUserId>,
    headers: OrgAdminHeaders,
    Query(data): Query<GetOrgUserData>,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;

    let user = match UserOrganization::get(&conn, user_id, org_uuid).await? {
        Some(user) => user,
        None => err!("The specified user isn't a member of the organization"),
    };

    // In this case, when groups are requested we also need to include collections.
    // Else these will not be shown in the interface, and could lead to missing collections when saved.
    let include_groups = data.include_groups.unwrap_or(false);
    Ok(Json(user.to_json_user_details(&conn, data.include_collections.unwrap_or(include_groups), include_groups).await?))
}

#[serde_as]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EditUserData {
    #[serde(deserialize_with = "crate::db::deserialize_membership_type")]
    r#type: UserOrgType,
    collections: Option<Vec<CollectionData>>,
    groups: Option<Vec<Uuid>>,
    access_all: Option<bool>,
}

async fn edit_user(
    conn: AutoTxn,
    Path(OrgUserId {
        org_uuid,
        user_id,
    }): Path<OrgUserId>,
    headers: OrgAdminHeaders,
    data: Json<EditUserData>,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let data: EditUserData = data.0;
    validate_org_groups(&conn, org_uuid, data.groups.iter().flatten().copied()).await?;

    let mut user_to_edit = match UserOrganization::get(&conn, user_id, org_uuid).await? {
        Some(user) => user,
        None => err!("The specified user isn't member of the organization"),
    };

    if data.r#type != user_to_edit.atype
        && (user_to_edit.atype >= UserOrgType::Admin || data.r#type >= UserOrgType::Admin)
        && headers.org_user_type != UserOrgType::Owner
    {
        err!("Only Owners can grant and remove Admin or Owner privileges")
    }

    if user_to_edit.atype == UserOrgType::Owner && headers.org_user_type != UserOrgType::Owner {
        err!("Only Owners can edit Owner users")
    }

    if user_to_edit.is_active_owner() && data.r#type != UserOrgType::Owner {
        // Removing owner permission, check that there is at least one other confirmed owner
        if UserOrganization::count_confirmed_by_org_and_type(&conn, org_uuid, UserOrgType::Owner).await? <= 1 {
            err!("Can't delete the last owner")
        }
    }

    // This check is also done at accept_invite(), _confirm_invite, _activate_user(), edit_user(), admin::update_user_org_type
    // It returns different error messages per function.
    if data.r#type < UserOrgType::Admin {
        match OrganizationPolicy::is_user_allowed(&conn, user_to_edit.user_uuid, org_uuid, true).await? {
            Ok(_) => {}
            Err(OrgPolicyErr::TwoFactorMissing) => {
                err!("You cannot modify this user to this type because it has no two-step login method activated");
            }
            Err(OrgPolicyErr::SingleOrgEnforced) => {
                err!("You cannot modify this user to this type because it is a member of an organization which forbids it");
            }
        }
    }

    // Newer clients don't know about `access_all`. It is kept then, but not across a change of role: a
    // demoted owner would still see everything, and no client would show it.
    user_to_edit.access_all = data.access_all.unwrap_or(user_to_edit.access_all && user_to_edit.atype == data.r#type);
    user_to_edit.atype = data.r#type;

    // Delete all the odd collections
    //TODO: fix this N+1
    for c in CollectionUser::find_by_organization_and_user_uuid(&conn, org_uuid, user_to_edit.user_uuid).await? {
        c.delete(&conn).await?;
    }

    // If no accessAll, add the collections received
    if !user_to_edit.access_all {
        for col in data.collections.iter().flatten() {
            match Collection::find_by_uuid_and_org(&conn, col.id, org_uuid).await? {
                None => err!("Collection not found in Organization"),
                Some(collection) => {
                    CollectionUser {
                        user_uuid: user_to_edit.user_uuid,
                        collection_uuid: collection.uuid,
                        read_only: col.read_only,
                        hide_passwords: col.hide_passwords,
                        manage: col.manage,
                    }
                    .save(&conn)
                    .await?;
                }
            }
        }
    }

    GroupUser::delete_all_by_user(&conn, user_to_edit.user_uuid, user_to_edit.organization_uuid).await?;

    for group in data.groups.iter().flatten() {
        let group_entry = GroupUser::new(*group, user_to_edit.user_uuid);
        group_entry.save(&conn).await?;
    }

    log_event(EventType::OrganizationUserUpdated, user_to_edit.user_uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn)
        .await?;

    user_to_edit.save(&conn).await?;

    conn.commit().await?;
    Ok(())
}

async fn bulk_delete_user(Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<OrgBulkIds>) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let data: OrgBulkIds = data.0;

    let mut bulk_response = Vec::new();
    let conn = DB.get().await.ise()?;
    //TODO: N+1 query
    for user_id in data.ids {
        let err_msg = match _delete_user(
            Path(OrgUserId {
                org_uuid,
                user_id,
            }),
            &headers,
            &conn,
        )
        .await
        {
            Ok(_) => String::new(),
            Err(e) => format!("{e}"),
        };

        bulk_response.push(json!(
            {
                "object": "OrganizationBulkConfirmResponseModel",
                "id": user_id,
                "error": err_msg
            }
        ))
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

async fn delete_user(path: Path<OrgUserId>, headers: OrgAdminHeaders) -> Result<()> {
    check_org_id(path.org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;
    _delete_user(path, &headers, &conn).await
}

async fn _delete_user(
    Path(OrgUserId {
        org_uuid,
        user_id,
    }): Path<OrgUserId>,
    headers: &OrgAdminHeaders,
    conn: &Conn,
) -> Result<()> {
    let user_to_delete = match UserOrganization::get(conn, user_id, org_uuid).await? {
        Some(user) => user,
        None => err!("User to delete isn't member of the organization"),
    };

    if user_to_delete.atype != UserOrgType::User && headers.org_user_type != UserOrgType::Owner {
        err!("Only Owners can delete Admins or Owners")
    }

    if user_to_delete.is_active_owner() {
        // Removing owner, check that there is at least one other confirmed owner
        if UserOrganization::count_confirmed_by_org_and_type(conn, org_uuid, UserOrgType::Owner).await? <= 1 {
            err!("Can't delete the last owner")
        }
    }

    log_event(EventType::OrganizationUserRemoved, user_to_delete.user_uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, conn)
        .await?;

    if let Some(user) = User::get(conn, user_to_delete.user_uuid).await? {
        ws_users().send_user_update(UpdateType::SyncOrgKeys, conn, &user).await?;
    }

    user_to_delete.delete(conn).await
}

async fn bulk_public_keys(conn: AutoTxn, Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<OrgBulkIds>) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let data: OrgBulkIds = data.0;

    let mut bulk_response = Vec::new();
    // Check all received UserOrg UUID's and find the matching User to retreive the public-key.
    // If the user does not exists, just ignore it, and do not return any information regarding that UserOrg UUID.
    // The web-vault will then ignore that user for the folowing steps.
    //TODO: N+1 query
    for user_id in data.ids {
        match UserOrganization::get(&conn, user_id, org_uuid).await? {
            Some(user_org) => match User::get(&conn, user_org.user_uuid).await? {
                Some(user) => bulk_response.push(json!(
                    {
                        "object": "organizationUserpublic_keyResponseModel",
                        "id": user_id,
                        "userId": user.uuid,
                        "key": user.public_key
                    }
                )),
                None => debug!("User doesn't exist"),
            },
            None => debug!("UserOrg doesn't exist"),
        }
    }

    conn.commit().await?;

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

use super::ciphers::CipherData;
use super::ciphers::update_cipher_from_data;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportCollectionData {
    /// Set when the user picked an existing collection to import into.
    id: Option<Uuid>,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportData {
    ciphers: Vec<CipherData>,
    collections: Vec<ImportCollectionData>,
    collection_relationships: Vec<RelationsData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelationsData {
    // Cipher index
    key: usize,
    // Collection index
    value: usize,
}

async fn post_org_import(mut conn: AutoTxn, Query(query): Query<OrgIdData>, headers: OrgAdminHeaders, data: Json<ImportData>) -> Result<()> {
    check_org_id(query.organization_id, headers.org_id)?;
    let data: ImportData = data.0;
    let org_uuid = query.organization_id;

    // Validate the import before continuing
    // Bitwarden does not process the import if there is one item invalid.
    // Since we check for the size of the encrypted note length, we need to do that here to pre-validate it.
    // TODO: See if we can optimize the whole cipher adding/importing and prevent duplicate code and checks.
    Cipher::validate_cipher_data(&data.ciphers)?;

    if data.collection_relationships.iter().any(|r| r.key >= data.ciphers.len() || r.value >= data.collections.len()) {
        err!("Invalid collection relationship")
    }

    let mut collections = Vec::with_capacity(data.collections.len());
    for coll in data.collections {
        let existing = match coll.id {
            Some(id) => Collection::get_for_org(&conn, org_uuid, id).await?,
            None => None,
        };
        let collection = match existing {
            Some(collection) => collection,
            None => {
                let collection = Collection::new(org_uuid, coll.name);
                collection.save(&conn).await?;
                collection
            }
        };
        collections.push(collection.uuid);
    }

    let headers: Headers = headers.into();

    let mut ciphers = Vec::new();
    for mut cipher_data in data.ciphers {
        // Whatever the export says, the items go to the organization of the URL.
        cipher_data.organization_id = Some(org_uuid);
        let mut cipher = Cipher::new(cipher_data.r#type, cipher_data.name.clone().unwrap_or_default());
        update_cipher_from_data(&mut cipher, cipher_data, &headers, false, &mut conn, UpdateType::None).await?;
        ciphers.push(cipher);
    }

    // Assign the collections
    for relation in data.collection_relationships {
        CollectionCipher::save(&conn, ciphers[relation.key].uuid, collections[relation.value]).await?;
    }

    conn.commit().await?;
    Ok(())
}

async fn list_policies(Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;
    let mut policies = OrganizationPolicy::find_by_org(&conn, org_uuid).await?;
    OrganizationPolicy::add_send_controls(org_uuid, &mut policies);
    let policies_json: Vec<Value> = policies.iter().map(OrganizationPolicy::to_json).collect();

    Ok(Json(json!({
        "data": policies_json,
        "object": "list",
        "continuationToken": null
    })))
}

#[derive(Deserialize)]
struct PoliciesToken {
    token: String,
}

async fn list_policies_token(Path(org_uuid): Path<Uuid>, Query(token): Query<PoliciesToken>) -> Result<Json<Value>> {
    let invite = crate::auth::decode_invite(&token.token)?;

    let invite_org_uuid = match invite.org_uuid {
        Some(invite_org_uuid) => invite_org_uuid,
        None => err!("Invalid token"),
    };

    if invite_org_uuid != org_uuid {
        err!("Token doesn't match request organization");
    }
    let conn = DB.get().await.ise()?;

    // TODO: We receive the invite token as ?token=<>, validate it contains the org id
    let policies = OrganizationPolicy::find_by_org(&conn, org_uuid).await?;
    let policies_json: Vec<Value> = policies.iter().map(OrganizationPolicy::to_json).collect();

    Ok(Json(json!({
        "data": policies_json,
        "object": "list",
        "continuationToken": null
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserIdQuery {
    user_id: Uuid,
}

//TODO: check authorization on this endpoint
async fn list_policies_invited_user(headers: OrgAdminHeaders, Path(org_uuid): Path<Uuid>, Query(user_id): Query<UserIdQuery>) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;

    if UserOrganization::get(&conn, user_id.user_id, org_uuid).await?.is_none() {
        err!("user not in organization");
    }

    let policies = OrganizationPolicy::find_by_org(&conn, org_uuid).await?;
    let policies_json: Vec<Value> = policies.iter().map(OrganizationPolicy::to_json).collect();

    Ok(Json(json!({
        "data": policies_json,
        "object": "list",
        "continuationToken": null
    })))
}

#[derive(Deserialize)]
struct OrgPolicy {
    org_uuid: Uuid,
    pol_type: OrgPolicyType,
}

// Any member may read this one, clients enforce it when the master password is changed.
async fn get_master_password_policy(Path(org_uuid): Path<Uuid>, headers: OrgHeaders) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;

    match OrganizationPolicy::find_by_org_and_type(&conn, org_uuid, OrgPolicyType::MasterPassword).await? {
        Some(policy) if policy.enabled => Ok(Json(policy.to_json())),
        _ => Err(Error::NotFound),
    }
}

async fn get_policy(
    Path(OrgPolicy {
        org_uuid,
        pol_type,
    }): Path<OrgPolicy>,
    headers: OrgAdminHeaders,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;

    let mut policies = OrganizationPolicy::find_by_org(&conn, org_uuid).await?;
    OrganizationPolicy::add_send_controls(org_uuid, &mut policies);
    let policy = policies.into_iter().find(|p| p.atype == pol_type).unwrap_or_else(|| OrganizationPolicy::new(org_uuid, pol_type, Value::Null));

    Ok(Json(policy.to_json()))
}

#[derive(Deserialize)]
struct PolicyData {
    enabled: bool,
    // r#type: i32,
    data: Option<Value>,
}

/// Newer clients wrap the policy, to send metadata next to it.
#[derive(Deserialize)]
#[serde(untagged)]
enum PutPolicyData {
    Nested {
        policy: PolicyData,
    },
    Flat(PolicyData),
}

async fn put_policy(
    conn: AutoTxn,
    Path(OrgPolicy {
        org_uuid,
        pol_type,
    }): Path<OrgPolicy>,
    headers: OrgAdminHeaders,
    Json(data): Json<PutPolicyData>,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let (PutPolicyData::Nested {
        policy: mut data,
    }
    | PutPolicyData::Flat(mut data)) = data;
    match pol_type {
        OrgPolicyType::SendControls => data.data = Some(OrganizationPolicy::validate_send_controls(data.enabled, data.data)?),
        OrgPolicyType::FillAssist if data.enabled => {
            // Clients download their rules for filling in forms from there.
            let url = data.data.as_ref().and_then(|d| d["rulesUrl"].as_str()).and_then(|url| url::Url::parse(url).ok());
            if !url.is_some_and(|url| url.scheme() == "https" && url.has_host()) {
                err!("The URL of the rules has to be a valid HTTPS URL")
            }
        }
        _ => {}
    }
    // When enabling the TwoFactorAuthentication policy, remove this org's members that do have 2FA
    if pol_type == OrgPolicyType::TwoFactorAuthentication && data.enabled {
        for member in UserOrganization::find_by_org(&conn, org_uuid).await?.into_iter() {
            let user_twofactor_disabled = TwoFactor::find_by_user_official(&conn, member.user_uuid).await?.is_empty();

            // Policy only applies to non-Owner/non-Admin members who have accepted joining the org
            // Invited users still need to accept the invite and will get an error when they try to accept the invite.
            // Revoked users have no access, and are checked when they get restored.
            if user_twofactor_disabled && member.atype < UserOrgType::Admin && !matches!(member.status(), UserOrgStatus::Invited | UserOrgStatus::Revoked) {
                if CONFIG.mail_enabled() {
                    let org = Organization::get(&conn, member.organization_uuid).await?.unwrap();
                    let user = User::get(&conn, member.user_uuid).await?.unwrap();

                    mail::send_2fa_removed_from_org(&user.email, &org.name).await?;
                }

                log_event(
                    EventType::OrganizationUserRemoved,
                    member.user_uuid,
                    org_uuid,
                    headers.user.uuid,
                    headers.device.atype,
                    Utc::now(),
                    headers.ip,
                    &conn,
                )
                .await?;

                member.delete(&conn).await?;
            }
        }
    }

    // When enabling the SingleOrg policy, remove this org's members that are members of other orgs
    if pol_type == OrgPolicyType::SingleOrg && data.enabled {
        for member in UserOrganization::find_by_org(&conn, org_uuid).await?.into_iter() {
            // Policy only applies to non-Owner/non-Admin members who have accepted joining the org
            // Exclude invited and revoked users when checking for this policy.
            // Those users will not be allowed to accept or be activated because of the policy checks done there.
            // We check if the count is larger then 1, because it includes this organization also.
            if member.atype < UserOrgType::Admin
                && !matches!(member.status(), UserOrgStatus::Invited | UserOrgStatus::Revoked)
                && UserOrganization::count_accepted_and_confirmed_by_user(&conn, member.user_uuid).await? > 1
            {
                if CONFIG.mail_enabled() {
                    let Some(org) = Organization::get(&conn, member.organization_uuid).await? else {
                        err!("org missing");
                    };
                    let Some(user) = User::get(&conn, member.user_uuid).await? else {
                        err!("user missing");
                    };

                    mail::send_single_org_removed_from_org(&user.email, &org.name).await?;
                }

                log_event(
                    EventType::OrganizationUserRemoved,
                    member.user_uuid,
                    org_uuid,
                    headers.user.uuid,
                    headers.device.atype,
                    Utc::now(),
                    headers.ip,
                    &conn,
                )
                .await?;

                member.delete(&conn).await?;
            }
        }
    }

    let mut policy = match OrganizationPolicy::find_by_org_and_type(&conn, org_uuid, pol_type).await? {
        Some(p) => p,
        None => OrganizationPolicy::new(org_uuid, pol_type, Value::Object(Default::default())),
    };

    policy.enabled = data.enabled;
    policy.data = data.data.unwrap_or(Value::Null);
    policy.save(&conn).await?;
    policy.sync_send_policies(&conn).await?;

    log_event(EventType::PolicyUpdated, policy.uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn).await?;

    conn.commit().await?;

    // Bitwarden has a push of its own for policies. This one is known to older clients as well.
    let conn = DB.get().await.ise()?;
    for member in UserOrganization::find_by_org(&conn, org_uuid).await?.into_iter().filter(|m| m.has_status(UserOrgStatus::Confirmed)) {
        if let Some(user) = User::get(&conn, member.user_uuid).await? {
            ws_users().send_user_update(UpdateType::SyncVault, &conn, &user).await?;
        }
    }

    Ok(Json(policy.to_json()))
}

#[allow(unused_variables)]
async fn get_organization_tax(Path(org_uuid): Path<Uuid>, _headers: Headers) -> Json<Value> {
    // Prevent a 404 error, which also causes Javascript errors.
    // Upstream sends "Only allowed when not self hosted." As an error message.
    // If we do the same it will also output this to the log, which is overkill.
    // An empty list/data also works fine.
    Json(_empty_data_json())
}

async fn get_plans() -> Json<Value> {
    // Respond with a minimal json just enough to allow the creation of an new organization.
    Json(json!({
        "object": "list",
        "data": [{
            "object": "plan",
            "type": 0,
            "product": 0,
            "name": "Free",
            "nameLocalizationKey": "planNameFree",
            "descriptionLocalizationKey": "planDescFree"
        }],
        "continuationToken": null
    }))
}

// We can't claim domains, but the policies page asks for them.
async fn get_claimed_domains(Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    Ok(Json(_empty_data_json()))
}

async fn get_plans_tax_rates(_headers: Headers) -> Json<Value> {
    // Prevent a 404 error, which also causes Javascript errors.
    Json(_empty_data_json())
}

fn _empty_data_json() -> Value {
    json!({
        "object": "list",
        "data": [],
        "continuationToken": null
    })
}

#[derive(Deserialize, Debug)]
#[allow(dead_code)]
#[serde(rename_all = "camelCase")]
struct OrgImportGroupData {
    name: String,        // "GroupName"
    external_id: String, // "cn=GroupName,ou=Groups,dc=example,dc=com"
    users: Vec<String>,  // ["uid=user,ou=People,dc=example,dc=com"]
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct OrgImportUserData {
    email: String, // "user@maildomain.net"
    #[allow(dead_code)]
    external_id: String, // "uid=user,ou=People,dc=example,dc=com"
    deleted: bool,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct OrgImportData {
    #[allow(dead_code)]
    groups: Vec<OrgImportGroupData>,
    overwrite_existing: bool,
    users: Vec<OrgImportUserData>,
}

//TODO: remove all data.0 stuff
async fn import(conn: AutoTxn, Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<OrgImportData>) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let data = data.0;

    // TODO: Currently we aren't storing the externalId's anywhere, so we also don't have a way
    // to differentiate between auto-imported users and manually added ones.
    // This means that this endpoint can end up removing users that were added manually by an admin,
    // as opposed to upstream which only removes auto-imported users.

    for user_data in &data.users {
        if user_data.deleted {
            // If user is marked for deletion and it exists, delete it, with the checks of any other removal
            if let Some(user_org) = UserOrganization::find_by_email_and_organization(&conn, &user_data.email, org_uuid).await? {
                let path = Path(OrgUserId {
                    org_uuid,
                    user_id: user_org.user_uuid,
                });
                _delete_user(path, &headers, &conn).await?;
            }

        // If user is not part of the organization, but it exists
        } else if UserOrganization::find_by_email_and_organization(&conn, &user_data.email, org_uuid).await?.is_none()
            && let Some(user) = User::find_by_email(&conn, &user_data.email).await?
        {
            let user_org_status = if CONFIG.mail_enabled() {
                UserOrgStatus::Invited
            } else {
                UserOrgStatus::Accepted // Automatically mark user as accepted if no email invites
            };

            let mut new_org_user = UserOrganization::new(user.uuid, org_uuid);
            new_org_user.access_all = false;
            new_org_user.atype = UserOrgType::User;
            new_org_user.status = user_org_status;

            new_org_user.save(&conn).await?;

            log_event(
                EventType::OrganizationUserInvited,
                new_org_user.user_uuid,
                org_uuid,
                headers.user.uuid,
                headers.device.atype,
                Utc::now(),
                headers.ip,
                &conn,
            )
            .await?;

            if CONFIG.mail_enabled() {
                let org_name = match Organization::get(&conn, org_uuid).await? {
                    Some(org) => org.name,
                    None => err!("Error looking up organization"),
                };

                mail::send_invite(&user, Some(org_uuid), &org_name, Some(headers.user.email.clone())).await?;
            }
        }
    }

    // If this flag is enabled, any user that isn't provided in the Users list will be removed (by default they will be kept unless they have Deleted == true)
    if data.overwrite_existing {
        for user_org in UserOrganization::find_by_org_and_type(&conn, org_uuid, UserOrgType::User).await? {
            if let Some(user_email) = User::get(&conn, user_org.user_uuid).await?.map(|u| u.email)
                && !data.users.iter().any(|u| u.email.to_lowercase() == user_email.to_lowercase())
            {
                log_event(
                    EventType::OrganizationUserRemoved,
                    user_org.user_uuid,
                    org_uuid,
                    headers.user.uuid,
                    headers.device.atype,
                    Utc::now(),
                    headers.ip,
                    &conn,
                )
                .await?;

                user_org.delete(&conn).await?;
            }
        }
    }

    conn.commit().await?;

    Ok(())
}

async fn bulk_revoke_organization_user(conn: AutoTxn, Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<Value>) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let data = convert_json_key_lcase_first(data.0);

    let mut bulk_response = Vec::new();
    match data["ids"].as_array() {
        Some(org_users) => {
            for user_id in org_users {
                let Ok(user_id) = Uuid::from_str(user_id.as_str().unwrap_or_default()) else {
                    err!("Malformed user_id");
                };

                let err_msg = match _revoke_organization_user(org_uuid, user_id, &headers, &conn).await {
                    Ok(_) => String::new(),
                    Err(e @ axol::Error::Internal(_)) => return Err(e),
                    Err(e) => format!("{e:?}"),
                };

                bulk_response.push(json!(
                    {
                        "object": "OrganizationUserBulkResponseModel",
                        "id": user_id,
                        "error": err_msg
                    }
                ));
            }
        }
        None => error!("No users to revoke"),
    }

    conn.commit().await?;

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

async fn revoke_organization_user(
    Path(OrgUserId {
        org_uuid,
        user_id,
    }): Path<OrgUserId>,
    headers: OrgAdminHeaders,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;
    _revoke_organization_user(org_uuid, user_id, &headers, &conn).await
}

/// Lets a member who won't hand their personal items to the organization step out instead, which
/// clients offer when the organization forbids personal items.
async fn revoke_self(Path(org_uuid): Path<Uuid>, headers: OrgHeaders) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;
    let mut member = headers.org_user;

    let policy = OrganizationPolicy::find_by_org_and_type(&conn, org_uuid, OrgPolicyType::PersonalOwnership).await?;
    // Admins and owners are exempt from the policy.
    if member.atype >= UserOrgType::Admin || !policy.is_some_and(|p| p.enabled) {
        err!("User is not eligible for self-revocation. The organization data ownership policy must be enabled and the user must be a confirmed member.")
    }

    member.revoke();
    member.save(&conn).await?;
    log_event(EventType::OrganizationUserSelfRevoked, headers.user.uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn)
        .await?;
    ws_users().send_user_update(UpdateType::SyncOrgKeys, &conn, &headers.user).await?;
    Ok(())
}

//TODO: there are a ton of places where identation can be squished
async fn _revoke_organization_user(org_uuid: Uuid, user_id: Uuid, headers: &OrgAdminHeaders, conn: &Conn) -> Result<()> {
    match UserOrganization::get(conn, user_id, org_uuid).await? {
        Some(mut user_org) if !user_org.revoked => {
            if user_org.user_uuid == headers.user.uuid {
                err!("You cannot revoke yourself")
            }
            if user_org.atype == UserOrgType::Owner && headers.org_user_type != UserOrgType::Owner {
                err!("Only owners can revoke other owners")
            }
            if user_org.is_active_owner() && UserOrganization::count_confirmed_by_org_and_type(conn, org_uuid, UserOrgType::Owner).await? <= 1 {
                err!("Organization must have at least one confirmed owner")
            }

            user_org.revoke();
            user_org.save(conn).await?;

            log_event(EventType::OrganizationUserRevoked, user_org.user_uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, conn)
                .await?;
        }
        Some(_) => err!("User is already revoked"),
        None => err!("User not found in organization"),
    }
    Ok(())
}

async fn bulk_restore_organization_user(conn: AutoTxn, Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<Value>) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let data = convert_json_key_lcase_first(data.0);

    let mut bulk_response = Vec::new();
    match data["ids"].as_array() {
        Some(org_users) => {
            for user_id in org_users {
                let Ok(user_id) = Uuid::from_str(user_id.as_str().unwrap_or_default()) else {
                    err!("Malformed user_id");
                };

                let err_msg = match _restore_organization_user(org_uuid, user_id, &headers, &conn).await {
                    Ok(_) => String::new(),
                    Err(e @ axol::Error::Internal(_)) => return Err(e),
                    Err(e) => format!("{e:?}"),
                };

                bulk_response.push(json!(
                    {
                        "object": "OrganizationUserBulkResponseModel",
                        "id": user_id,
                        "error": err_msg
                    }
                ));
            }
        }
        None => error!("No users to restore"),
    }

    conn.commit().await?;

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

async fn restore_organization_user(
    Path(OrgUserId {
        org_uuid,
        user_id,
    }): Path<OrgUserId>,
    headers: OrgAdminHeaders,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;
    _restore_organization_user(org_uuid, user_id, &headers, &conn).await
}

async fn _restore_organization_user(org_uuid: Uuid, user_id: Uuid, headers: &OrgAdminHeaders, conn: &Conn) -> Result<()> {
    match UserOrganization::get(conn, user_id, org_uuid).await? {
        Some(mut user_org) if user_org.revoked => {
            if user_org.user_uuid == headers.user.uuid {
                err!("You cannot restore yourself")
            }
            if user_org.atype == UserOrgType::Owner && headers.org_user_type != UserOrgType::Owner {
                err!("Only owners can restore other owners")
            }

            // This check is also done at accept_invite(), _confirm_invite, _activate_user(), edit_user(), admin::update_user_org_type
            // It returns different error messages per function.
            if user_org.atype < UserOrgType::Admin {
                match OrganizationPolicy::is_user_allowed(conn, user_org.user_uuid, org_uuid, false).await? {
                    Ok(_) => {}
                    Err(OrgPolicyErr::TwoFactorMissing) => {
                        err!("You cannot restore this user because it has no two-step login method activated");
                    }
                    Err(OrgPolicyErr::SingleOrgEnforced) => {
                        err!("You cannot restore this user because it is a member of an organization which forbids it");
                    }
                }
            }

            user_org.restore();
            user_org.save(conn).await?;

            log_event(EventType::OrganizationUserRestored, user_org.user_uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, conn)
                .await?;
        }
        Some(_) => err!("User is already active"),
        None => err!("User not found in organization"),
    }
    Ok(())
}

async fn get_groups(Path(org_uuid): Path<Uuid>, headers: ManagerHeadersLoose) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let groups: Vec<Value> = if CONFIG.advanced.org_groups_enabled {
        let conn = DB.get().await.ise()?;

        let groups = Group::find_by_organization(&conn, org_uuid).await?;
        let mut groups_json = Vec::with_capacity(groups.len());
        for g in groups {
            groups_json.push(g.to_json_details(&conn).await?);
        }
        groups_json
    } else {
        // The Bitwarden clients seem to call this API regardless of whether groups are enabled,
        // so just act as if there are no groups.
        Vec::with_capacity(0)
    };

    Ok(Json(json!({
        "data": groups,
        "object": "list",
        "continuationToken": null,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupRequest {
    name: String,
    access_all: Option<bool>,
    external_id: Option<String>,
    collections: Vec<SelectionReadOnly>,
    users: Vec<Uuid>,
}

impl GroupRequest {
    pub fn to_group(&self, organizations_uuid: Uuid) -> Group {
        Group::new(organizations_uuid, self.name.clone(), self.access_all.unwrap_or(false), self.external_id.clone())
    }

    /// Newer clients don't know about `access_all`, and don't always send the external id. Both stay
    /// as they are then.
    pub fn update_group(&self, mut group: Group) -> Group {
        group.name.clone_from(&self.name);
        if let Some(access_all) = self.access_all {
            group.access_all = access_all;
        }
        if self.external_id.is_some() {
            group.set_external_id(self.external_id.clone());
        }
        group
    }

    /// Validate that all the collections and members belong to the provided organization
    /// (dani's `GroupRequest::validate`, CVE-2024-56335).
    pub async fn validate(&self, org_uuid: Uuid, conn: &Conn) -> Result<()> {
        validate_org_collections(conn, org_uuid, self.collections.iter().map(|c| c.id)).await?;
        validate_org_members(conn, org_uuid, self.users.iter().copied()).await
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SelectionReadOnly {
    id: Uuid,
    read_only: bool,
    hide_passwords: bool,
    #[serde(default)]
    manage: bool,
}

impl SelectionReadOnly {
    pub fn to_collection_group(&self, group_uuid: Uuid) -> CollectionGroup {
        CollectionGroup::new(self.id, group_uuid, self.read_only, self.hide_passwords, self.manage)
    }

    pub fn to_collection_group_details_read_only(collection_group: &CollectionGroup) -> SelectionReadOnly {
        SelectionReadOnly {
            id: collection_group.group_uuid,
            read_only: collection_group.read_only,
            hide_passwords: collection_group.hide_passwords,
            manage: collection_group.manage,
        }
    }

    pub fn to_collection_user_details_read_only(collection_user: &CollectionUser) -> SelectionReadOnly {
        SelectionReadOnly {
            id: collection_user.user_uuid,
            read_only: collection_user.read_only,
            hide_passwords: collection_user.hide_passwords,
            manage: collection_user.manage,
        }
    }

    pub fn to_json(&self) -> Value {
        json!(self)
    }
}

async fn post_groups(conn: AutoTxn, Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<GroupRequest>) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    if !CONFIG.advanced.org_groups_enabled {
        err!("Group support is disabled");
    }

    let group_request = data.0;
    group_request.validate(org_uuid, &conn).await?;
    let group = group_request.to_group(org_uuid);

    let group_uuid = group.uuid;
    let out = add_update_group(group, group_request.collections, group_request.users, org_uuid, &headers, &conn).await?;

    log_event(EventType::GroupCreated, group_uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn).await?;

    conn.commit().await?;
    Ok(out)
}

#[derive(Deserialize)]
struct OrgGroupId {
    org_uuid: Uuid,
    group_id: Uuid,
}

#[derive(Deserialize)]
struct OrgGroupUserId {
    org_uuid: Uuid,
    group_id: Uuid,
    user_id: Uuid,
}

async fn put_group(
    conn: AutoTxn,
    Path(OrgGroupId {
        org_uuid,
        group_id,
    }): Path<OrgGroupId>,
    headers: OrgAdminHeaders,
    data: Json<GroupRequest>,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    if !CONFIG.advanced.org_groups_enabled {
        err!("Group support is disabled");
    }

    let group = match Group::get_for_org(&conn, group_id, org_uuid).await? {
        Some(group) => group,
        None => err!("Group not found"),
    };

    let group_request = data.0;
    group_request.validate(org_uuid, &conn).await?;
    let updated_group = group_request.update_group(group);

    CollectionGroup::delete_all_by_group(&conn, group_id).await?;
    GroupUser::delete_all_by_group(&conn, group_id).await?;

    log_event(EventType::GroupUpdated, updated_group.uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn).await?;

    let out = add_update_group(updated_group, group_request.collections, group_request.users, org_uuid, &headers, &conn).await?;
    conn.commit().await?;
    Ok(out)
}

async fn add_update_group(
    mut group: Group,
    collections: Vec<SelectionReadOnly>,
    users: Vec<Uuid>,
    org_uuid: Uuid,
    headers: &OrgAdminHeaders,
    conn: &Conn,
) -> Result<Json<Value>> {
    group.save(conn).await?;

    for selection_read_only_request in collections {
        let collection_group = selection_read_only_request.to_collection_group(group.uuid);
        collection_group.save(conn).await?;
    }

    for assigned_user_id in users {
        let user_entry = GroupUser::new(group.uuid, assigned_user_id);
        user_entry.save(conn).await?;

        log_event(EventType::OrganizationUserUpdatedGroups, assigned_user_id, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, conn)
            .await?;
    }

    Ok(Json(json!({
        "id": group.uuid,
        "organizationId": group.organization_uuid,
        "name": group.name,
        "accessAll": group.access_all,
        "externalId": group.external_id
    })))
}

async fn get_group_details(
    Path(OrgGroupId {
        org_uuid,
        group_id,
    }): Path<OrgGroupId>,
    headers: OrgAdminHeaders,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    if !CONFIG.advanced.org_groups_enabled {
        err!("Group support is disabled");
    }
    let conn = DB.get().await.ise()?;

    let group = match Group::get_for_org(&conn, group_id, org_uuid).await? {
        Some(group) => group,
        _ => err!("Group could not be found!"),
    };

    Ok(Json(group.to_json_details(&conn).await?))
}

async fn _delete_group(org_uuid: Uuid, group_id: Uuid, headers: &OrgAdminHeaders, conn: &Conn) -> Result<()> {
    let group = match Group::get_for_org(conn, group_id, org_uuid).await? {
        Some(group) => group,
        _ => err!("Group not found"),
    };

    log_event(EventType::GroupDeleted, group.uuid, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, conn).await?;

    group.delete(conn).await
}

async fn delete_group(
    Path(OrgGroupId {
        org_uuid,
        group_id,
    }): Path<OrgGroupId>,
    headers: OrgAdminHeaders,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    if !CONFIG.advanced.org_groups_enabled {
        err!("Group support is disabled");
    }
    let conn = DB.get().await.ise()?;
    _delete_group(org_uuid, group_id, &headers, &conn).await?;
    Ok(())
}

async fn bulk_delete_groups(conn: AutoTxn, Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<OrgBulkIds>) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    if !CONFIG.advanced.org_groups_enabled {
        err!("Group support is disabled");
    }

    let data: OrgBulkIds = data.0;

    for group_id in data.ids {
        _delete_group(org_uuid, group_id, &headers, &conn).await?
    }
    conn.commit().await?;
    Ok(())
}

async fn get_group(
    Path(OrgGroupId {
        org_uuid,
        group_id,
    }): Path<OrgGroupId>,
    headers: OrgAdminHeaders,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    if !CONFIG.advanced.org_groups_enabled {
        err!("Group support is disabled");
    }
    let conn = DB.get().await.ise()?;

    let group = match Group::get_for_org(&conn, group_id, org_uuid).await? {
        Some(group) => group,
        _ => err!("Group not found"),
    };

    Ok(Json(group.to_json()))
}

async fn get_group_users(
    Path(OrgGroupId {
        org_uuid,
        group_id,
    }): Path<OrgGroupId>,
    headers: OrgAdminHeaders,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    if !CONFIG.advanced.org_groups_enabled {
        err!("Group support is disabled");
    }
    let conn = DB.get().await.ise()?;

    match Group::get_for_org(&conn, group_id, org_uuid).await? {
        Some(_) => { /* Do nothing */ }
        _ => err!("Group could not be found!"),
    };

    let group_users: Vec<Uuid> = GroupUser::find_by_group(&conn, group_id).await?.iter().map(|entry| entry.user_uuid).collect();

    Ok(Json(json!(group_users)))
}

async fn put_group_users(
    conn: AutoTxn,
    Path(OrgGroupId {
        org_uuid,
        group_id,
    }): Path<OrgGroupId>,
    headers: OrgAdminHeaders,
    data: Json<Vec<Uuid>>,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    if !CONFIG.advanced.org_groups_enabled {
        err!("Group support is disabled");
    }

    match Group::get_for_org(&conn, group_id, org_uuid).await? {
        Some(_) => { /* Do nothing */ }
        _ => err!("Group could not be found!"),
    };

    let assigned_user_ids = data.0;
    validate_org_members(&conn, org_uuid, assigned_user_ids.iter().copied()).await?;

    GroupUser::delete_all_by_group(&conn, group_id).await?;

    for assigned_user_id in assigned_user_ids {
        let user_entry = GroupUser::new(group_id, assigned_user_id);
        user_entry.save(&conn).await?;

        log_event(EventType::OrganizationUserUpdatedGroups, assigned_user_id, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn)
            .await?;
    }

    conn.commit().await?;

    Ok(())
}

async fn get_user_groups(
    Path(OrgUserId {
        org_uuid,
        user_id,
    }): Path<OrgUserId>,
    headers: OrgAdminHeaders,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    if !CONFIG.advanced.org_groups_enabled {
        err!("Group support is disabled");
    }
    let conn = DB.get().await.ise()?;

    match UserOrganization::get(&conn, user_id, org_uuid).await? {
        Some(_) => { /* Do nothing */ }
        _ => err!("User could not be found!"),
    };

    let user_groups: Vec<Uuid> = GroupUser::find_by_user(&conn, user_id, org_uuid).await?.iter().map(|entry| entry.group_uuid).collect();

    Ok(Json(json!(user_groups)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrganizationUserUpdateGroupsRequest {
    group_ids: Vec<Uuid>,
}

async fn put_user_groups(
    conn: AutoTxn,
    Path(OrgUserId {
        org_uuid,
        user_id,
    }): Path<OrgUserId>,
    headers: OrgAdminHeaders,
    data: Json<OrganizationUserUpdateGroupsRequest>,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    if !CONFIG.advanced.org_groups_enabled {
        err!("Group support is disabled");
    }

    match UserOrganization::get(&conn, user_id, org_uuid).await? {
        Some(_) => { /* Do nothing */ }
        _ => err!("User could not be found!"),
    };

    let known_groups = Group::find_by_organization(&conn, org_uuid).await?.into_iter().map(|x| x.uuid).collect::<HashSet<Uuid>>();

    for id in &data.0.group_ids {
        if !known_groups.contains(id) {
            err!("referenced unknown group");
        }
    }

    GroupUser::delete_all_by_user(&conn, user_id, org_uuid).await?;

    let assigned_group_ids = data.0;
    for assigned_group_id in assigned_group_ids.group_ids {
        let group_user = GroupUser::new(assigned_group_id, user_id);
        group_user.save(&conn).await?;
    }

    log_event(EventType::OrganizationUserUpdatedGroups, user_id, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn).await?;

    conn.commit().await?;

    Ok(())
}

async fn delete_group_user(
    Path(OrgGroupUserId {
        org_uuid,
        group_id,
        user_id,
    }): Path<OrgGroupUserId>,
    headers: OrgAdminHeaders,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    if !CONFIG.advanced.org_groups_enabled {
        err!("Group support is disabled");
    }
    let conn = DB.get().await.ise()?;

    match UserOrganization::get(&conn, user_id, org_uuid).await? {
        Some(_) => { /* Do nothing */ }
        _ => err!("User could not be found!"),
    };

    match Group::get_for_org(&conn, group_id, org_uuid).await? {
        Some(_) => { /* Do nothing */ }
        _ => err!("Group could not be found!"),
    };

    log_event(EventType::OrganizationUserUpdatedGroups, user_id, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn).await?;

    GroupUser::delete_by_group_uuid_and_user_id(&conn, group_id, user_id).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrganizationUserResetPasswordEnrollmentRequest {
    reset_password_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecoverAccountData {
    #[serde(flatten)]
    new_credentials: NewCredentialsData,
    #[serde(default)]
    reset_master_password: bool,
    #[serde(default)]
    reset_two_factor: bool,
}

async fn get_organization_public_key(Path(org_uuid): Path<Uuid>, headers: Headers) -> Result<Json<Value>> {
    let conn = DB.get().await.ise()?;

    // Any membership status will do: joining members need the key to enroll in password reset.
    if UserOrganization::get(&conn, headers.user.uuid, org_uuid).await?.is_none_or(|m| m.revoked) {
        return Err(Error::NotFound);
    }
    let org = Organization::get(&conn, org_uuid).await?.ok_or(Error::NotFound)?;

    Ok(Json(json!({
        "object": "organizationPublicKey",
        "publicKey": org.public_key,
    })))
}

/// Resets a member's password. Newer clients use [`put_recover_account`].
async fn put_reset_password(Path(path): Path<OrgUserId>, headers: OrgAdminHeaders, data: Json<RecoverAccountData>) -> Result<()> {
    let data = RecoverAccountData {
        reset_master_password: true,
        reset_two_factor: false,
        ..data.0
    };
    recover_account(path, headers, data).await
}

async fn put_recover_account(Path(path): Path<OrgUserId>, headers: OrgAdminHeaders, data: Json<RecoverAccountData>) -> Result<()> {
    recover_account(path, headers, data.0).await
}

async fn recover_account(
    OrgUserId {
        org_uuid,
        user_id,
    }: OrgUserId,
    headers: OrgAdminHeaders,
    data: RecoverAccountData,
) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;
    if !data.reset_master_password && !data.reset_two_factor {
        err!("At least one recovery action must be requested.")
    }
    let conn = DB.get().await.ise()?;

    let org = match Organization::get(&conn, org_uuid).await? {
        Some(org) => org,
        None => err!("Required organization not found"),
    };

    let org_user = match UserOrganization::get(&conn, user_id, org.uuid).await? {
        Some(user) => user,
        None => err!("User to reset isn't member of required organization"),
    };

    let mut user = match User::get(&conn, org_user.user_uuid).await? {
        Some(user) => user,
        None => err!("User not found"),
    };

    check_reset_password_applicable_and_permissions(org_uuid, user_id, &headers, &conn).await?;

    if org_user.reset_password_key.is_none() {
        err!("Password reset not or not correctly enrolled");
    }
    if org_user.status() != UserOrgStatus::Confirmed {
        err!("Organization user must be confirmed for password reset functionality");
    }

    // Checked before the email below, so that a rejected request doesn't announce a new password.
    let new_password = if data.reset_master_password {
        Some(data.new_credentials.validate_keeping_kdf(&user)?)
    } else {
        None
    };

    // Sending email before resetting password to ensure working email configuration and the resulting
    // user notification. Also this might add some protection against security flaws and misuse
    if let Err(e) = mail::send_admin_reset_password(&user.email, &user.name, &org.name, data.reset_master_password, data.reset_two_factor).await {
        err!(format!("Error sending user reset password email: {e:#?}"));
    }

    if let Some(new) = new_password {
        user.set_password(&new.master_password_hash, Some(new.key), true, None, &conn).await?;
        // Force the member to change this admin-chosen password the next time they log in.
        user.force_password_reset = true;
    }
    if data.reset_two_factor {
        TwoFactor::delete_all_by_user(&conn, user.uuid).await?;
        Device::clear_twofactor_remember_by_user(&conn, user.uuid).await?;
        user.totp_recover = None;
        remove_from_orgs_requiring_2fa(&user, &conn).await?;
    }
    user.save(&conn).await?;

    ws_users().send_logout(&user, &conn, None).await?;

    for (reset, event) in
        [(data.reset_master_password, EventType::OrganizationUserAdminResetPassword), (data.reset_two_factor, EventType::OrganizationUserAdminResetTwoFactor)]
    {
        if reset {
            log_event(event, user_id, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn).await?;
        }
    }

    Ok(())
}

async fn get_reset_password_details(
    Path(OrgUserId {
        org_uuid,
        user_id,
    }): Path<OrgUserId>,
    headers: OrgAdminHeaders,
) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;

    let org = match Organization::get(&conn, org_uuid).await? {
        Some(org) => org,
        None => err!("Required organization not found"),
    };

    let org_user = match UserOrganization::get(&conn, user_id, org_uuid).await? {
        Some(user) => user,
        None => err!("User to reset isn't member of required organization"),
    };

    let user = match User::get(&conn, org_user.user_uuid).await? {
        Some(user) => user,
        None => err!("User not found"),
    };

    check_reset_password_applicable_and_permissions(org_uuid, user_id, &headers, &conn).await?;

    // https://github.com/bitwarden/server/blob/3b50ccb9f804efaacdc46bed5b60e5b28eddefcf/src/Api/Models/Response/Organizations/OrganizationUserResponseModel.cs#L111
    Ok(Json(json!({
        "object": "organizationUserResetPasswordDetails",
        "kdf":user.client_kdf_type,
        "kdfIterations":user.client_kdf_iter,
        "kdfMemory":user.client_kdf_memory,
        "kdfParallelism":user.client_kdf_parallelism,
        "masterPasswordSalt": user.email,
        "resetPasswordKey":org_user.reset_password_key,
        "encryptedPrivateKey":org.private_key,
        "v2UpgradeToken": org_user.v2_upgrade_token,
    })))
}

async fn check_reset_password_applicable_and_permissions(org_uuid: Uuid, user_id: Uuid, headers: &OrgAdminHeaders, conn: &Conn) -> Result<()> {
    check_reset_password_applicable(org_uuid, conn).await?;

    let target_user = match UserOrganization::get(conn, user_id, org_uuid).await? {
        Some(user) => user,
        None => err!("Reset target user not found"),
    };

    // Resetting user must be higher/equal to user to reset
    match headers.org_user_type {
        UserOrgType::Owner => Ok(()),
        UserOrgType::Admin if target_user.atype <= UserOrgType::Admin => Ok(()),
        _ => err!("No permission to reset this user's password"),
    }
}

async fn check_reset_password_applicable(org_uuid: Uuid, conn: &Conn) -> Result<()> {
    if !CONFIG.mail_enabled() {
        err!("Password reset is not supported on an email-disabled instance.");
    }

    let policy = match OrganizationPolicy::find_by_org_and_type(conn, org_uuid, OrgPolicyType::ResetPassword).await? {
        Some(p) => p,
        None => err!("Policy not found"),
    };

    if !policy.enabled {
        err!("Reset password policy not enabled");
    }

    Ok(())
}

async fn get_organization_private_key(Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;
    let org = Organization::get(&conn, org_uuid).await?.ok_or(Error::NotFound)?;

    Ok(Json(json!({
        "object": "organizationPrivateKey",
        "privateKey": org.private_key,
    })))
}

/// The members whose account recovery key still wraps the user key they had before their upgrade to
/// v2 encryption. A client of an owner or admin re-wraps them, see [`post_v2_upgrades`].
async fn get_pending_v2_upgrades(Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    let conn = DB.get().await.ise()?;
    // Only an owner may recover, and so read the key of, another owner.
    let include_owners = headers.org_user_type == UserOrgType::Owner;
    let pending: Vec<Value> = UserOrganization::find_pending_v2_upgrades(&conn, org_uuid, include_owners)
        .await?
        .into_iter()
        .map(|(member, key_id)| {
            json!({
                "object": "organizationUserPendingV2Upgrade",
                "organizationUserId": member.user_uuid,
                "userKeyId": key_id,
                "accountRecoveryKey": member.reset_password_key,
                "v2UpgradeToken": member.v2_upgrade_token,
            })
        })
        .collect();

    Ok(Json(json!({
        "object": "list",
        "data": pending,
        "continuationToken": null,
    })))
}

#[derive(Deserialize)]
struct V2UpgradesData {
    upgrades: Vec<V2UpgradeData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct V2UpgradeData {
    organization_user_id: Uuid,
    /// The key `account_recovery_key` wraps, which must still be the member's.
    user_key_id: KeyId,
    /// None when the upgrade token was unusable. The member is no longer enrolled then.
    account_recovery_key: Option<String>,
}

async fn post_v2_upgrades(conn: AutoTxn, Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<V2UpgradesData>) -> Result<()> {
    check_org_id(org_uuid, headers.org_id)?;

    for upgrade in data.0.upgrades {
        let member = UserOrganization::get(&conn, upgrade.organization_user_id, org_uuid).await?.ok_or(Error::NotFound)?;
        if member.atype == UserOrgType::Owner && headers.org_user_type != UserOrgType::Owner {
            return Err(Error::NotFound);
        }
        let withdrawn = upgrade.account_recovery_key.is_none();
        // Not applied when the member's key or enrollment changed in the meantime.
        if member.apply_v2_upgrade(&conn, &upgrade.user_key_id, upgrade.account_recovery_key).await? && withdrawn {
            log_event(
                EventType::OrganizationUserResetPasswordWithdraw,
                member.user_uuid,
                org_uuid,
                headers.user.uuid,
                headers.device.atype,
                Utc::now(),
                headers.ip,
                &conn,
            )
            .await?;
        }
    }

    conn.commit().await?;
    Ok(())
}

async fn put_reset_password_enrollment(
    Path(OrgUserId {
        org_uuid,
        user_id,
    }): Path<OrgUserId>,
    headers: Headers,
    data: Json<OrganizationUserResetPasswordEnrollmentRequest>,
) -> Result<()> {
    let conn = DB.get().await.ise()?;

    if user_id != headers.user.uuid {
        err!("path and token mismatch for uuid");
    }

    let mut org_user = match UserOrganization::get(&conn, headers.user.uuid, org_uuid).await? {
        Some(u) if u.has_status(UserOrgStatus::Confirmed) => u,
        _ => err!("User to enroll isn't member of required organization"),
    };

    check_reset_password_applicable(org_uuid, &conn).await?;

    let reset_request = data.0;

    if reset_request.reset_password_key.is_none() && OrganizationPolicy::org_is_reset_password_auto_enroll(&conn, org_uuid).await? {
        err!("Reset password can't be withdrawed due to an enterprise policy");
    }

    org_user.reset_password_key = reset_request.reset_password_key;
    org_user.v2_upgrade_token = None;
    org_user.save(&conn).await?;

    let log_id = if org_user.reset_password_key.is_some() {
        EventType::OrganizationUserResetPasswordEnroll
    } else {
        EventType::OrganizationUserResetPasswordWithdraw
    };

    log_event(log_id, user_id, org_uuid, headers.user.uuid, headers.device.atype, Utc::now(), headers.ip, &conn).await?;

    Ok(())
}

// This is a new function active since the v2022.9.x clients.
// It combines the previous two calls done before.
// We call those two functions here and combine them our selfs.
//
// NOTE: It seems clients can't handle uppercase-first keys!!
//       We need to convert all keys so they have the first character to be a lowercase.
//       Else the export will be just an empty JSON file.
async fn get_org_export(Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    use semver::{Version, VersionReq};

    // Since version v2023.1.0 the format of the export is different.
    // Also, this endpoint was created since v2022.9.0.
    // Therefore, we will check for any version smaller then v2023.1.0 and return a different response.
    // If we can't determine the version, we will use the latest default v2023.1.0 and higher.
    // https://github.com/bitwarden/server/blob/9ca93381ce416454734418c3a9f99ab49747f1b6/src/Api/Controllers/OrganizationExportController.cs#L44
    let use_list_response_model = if let Some(client_version) = headers.client_version {
        let ver_match = VersionReq::parse("<2023.1.0").unwrap();
        Version::parse(&client_version).is_ok_and(|version| ver_match.matches(&version))
    } else {
        false
    };
    let conn = DB.get().await.ise()?;

    // Also both main keys here need to be lowercase, else the export will fail.
    Ok(if use_list_response_model {
        // Backwards compatible pre v2023.1.0 response
        Json(json!({
            "collections": {
                "data": convert_json_key_lcase_first(_get_org_collections(&conn, org_uuid).await?),
                "object": "list",
                "continuationToken": null,
            },
            "ciphers": {
                "data": convert_json_key_lcase_first(Value::Array(_get_org_details(org_uuid, headers.user.uuid, &conn).await?)),
                "object": "list",
                "continuationToken": null,
            }
        }))
    } else {
        // v2023.1.0 and newer response
        Json(json!({
            "collections": convert_json_key_lcase_first(_get_org_collections(&conn, org_uuid).await?),
            "ciphers": convert_json_key_lcase_first(Value::Array(_get_org_details(org_uuid, headers.user.uuid, &conn).await?)),
        }))
    })
}

async fn _api_key(org_uuid: Uuid, rotate: bool, headers: OrgAdminHeaders, data: PasswordData) -> Result<Json<Value>> {
    let user = headers.user;

    // Validate the admin users password
    user.check_valid_password_data(&data)?;
    let conn = DB.get().await.ise()?;

    let org_api_key = match OrganizationApiKey::find_by_org_uuid(&conn, org_uuid).await? {
        Some(mut org_api_key) => {
            if rotate {
                org_api_key.api_key = crate::crypto::generate_api_key();
                org_api_key.revision_date = chrono::Utc::now();
                org_api_key.save(&conn).await.expect("Error rotating organization API Key");
            }
            org_api_key
        }
        None => {
            let api_key = crate::crypto::generate_api_key();
            let new_org_api_key = OrganizationApiKey::new(org_uuid, api_key);
            new_org_api_key.save(&conn).await.expect("Error creating organization API Key");
            new_org_api_key
        }
    };

    Ok(Json(json!({
      "apiKey": org_api_key.api_key,
      "revisionDate": crate::util::format_date(&org_api_key.revision_date),
      "object": "apiKey",
    })))
}

async fn api_key(Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<PasswordData>) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    _api_key(org_uuid, false, headers, data.0).await
}

async fn rotate_api_key(Path(org_uuid): Path<Uuid>, headers: OrgAdminHeaders, data: Json<PasswordData>) -> Result<Json<Value>> {
    check_org_id(org_uuid, headers.org_id)?;
    _api_key(org_uuid, true, headers, data.0).await
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::test_harness::TestClient;

    #[tokio::test]
    async fn create_org_makes_creator_owner() {
        let client = TestClient::register_and_login().await;

        let org = client.create_org("Acme").await;
        assert_eq!(org["object"], "organization");
        assert_eq!(org["name"], "Acme");
        let org_id = org["id"].as_str().expect("org id").to_string();

        // The creator (an Owner) can fetch the org details.
        let got = client.get(&format!("/api/organizations/{org_id}")).await;
        got.assert_ok();
        assert_eq!(got.json()["id"], org_id);
    }

    #[tokio::test]
    async fn new_org_has_its_seed_collection() {
        let client = TestClient::register_and_login().await;
        let org_id = client.create_org("Collected").await["id"].as_str().unwrap().to_string();

        let resp = client.get(&format!("/api/organizations/{org_id}/collections")).await;
        resp.assert_ok();
        let data = resp.json();
        assert_eq!(data["object"], "list");
        assert!(!data["data"].as_array().unwrap().is_empty(), "org should have a seed collection: {}", resp.body);
    }

    #[tokio::test]
    async fn non_member_cannot_read_org() {
        let owner = TestClient::register_and_login().await;
        let outsider = TestClient::register_and_login().await;
        let org_id = owner.create_org("Private").await["id"].as_str().unwrap().to_string();

        let resp = outsider.get(&format!("/api/organizations/{org_id}")).await;
        assert!(resp.status >= 400, "non-member should not read org, got {}: {}", resp.status, resp.body);
    }

    #[tokio::test]
    async fn invite_and_confirm_member() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Team").await["id"].as_str().unwrap().to_string();

        let member_id = owner.add_org_member(&org_id, &member).await;

        // The member now appears (Confirmed == status 2) in the org's user list.
        let users = owner.get(&format!("/api/organizations/{org_id}/users")).await;
        users.assert_ok();
        let users_json = users.json();
        let entry = users_json["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["userId"].as_str() == Some(member_id.to_string().as_str()))
            .expect("member should be in the org user list");
        assert_eq!(entry["status"], 2, "member should be Confirmed: {}", users.body);

        // The member sees the org in their own profile.
        let profile = member.get("/api/accounts/profile").await;
        profile.assert_ok();
        let profile_json = profile.json();
        let org_ids: Vec<&str> = profile_json["organizations"].as_array().unwrap().iter().filter_map(|o| o["id"].as_str()).collect();
        assert!(org_ids.contains(&org_id.as_str()), "member's profile should list the org: {}", profile.body);
    }

    #[tokio::test]
    async fn org_member_with_access_all_sees_org_cipher() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Shared").await["id"].as_str().unwrap().to_string();
        owner.add_org_member(&org_id, &member).await;

        // Owner creates an org-owned cipher in the seed collection.
        let cols = owner.get(&format!("/api/organizations/{org_id}/collections")).await;
        let cols_json = cols.json();
        let col_id = cols_json["data"].as_array().unwrap()[0]["id"].as_str().unwrap().to_string();
        let body = serde_json::json!({
            "cipher": {
                "type": 1,
                "name": "2.shareditem|mac",
                "organizationId": org_id,
                "login": { "username": "2.u|mac", "password": "2.p|mac" },
                "lastKnownRevisionDate": null,
            },
            "collectionIds": [col_id],
        });
        let cipher_id = owner.post("/api/ciphers/create", body).await.json()["id"].as_str().unwrap().to_string();

        // The access-all member sees it in their sync.
        let sync = member.get("/api/sync").await;
        sync.assert_ok();
        let sync_json = sync.json();
        let ids: Vec<&str> = sync_json["ciphers"].as_array().unwrap().iter().filter_map(|c| c["id"].as_str()).collect();
        assert!(ids.contains(&cipher_id.as_str()), "member should see the org cipher: {}", sync.body);
    }

    #[tokio::test]
    async fn scoped_member_sees_only_assigned_collection() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Scoped").await["id"].as_str().unwrap().to_string();

        // Two collections: the seed one and a new one.
        let seed_col =
            owner.get(&format!("/api/organizations/{org_id}/collections")).await.json()["data"].as_array().unwrap()[0]["id"].as_str().unwrap().to_string();
        let other_col = owner.create_org_collection(&org_id, "2.other|mac").await;

        let visible = owner.create_org_cipher(&org_id, &seed_col, "2.visible|mac").await["id"].as_str().unwrap().to_string();
        let hidden = owner.create_org_cipher(&org_id, &other_col, "2.hidden|mac").await["id"].as_str().unwrap().to_string();

        // Member is scoped to the seed collection only.
        owner.add_org_member_scoped(&org_id, &member, &[(seed_col.as_str(), false, false)]).await;

        let sync = member.get("/api/sync").await;
        sync.assert_ok();
        let sync_json = sync.json();
        let ids: Vec<&str> = sync_json["ciphers"].as_array().unwrap().iter().filter_map(|c| c["id"].as_str()).collect();
        assert!(ids.contains(&visible.as_str()), "member should see cipher in assigned collection: {}", sync.body);
        assert!(!ids.contains(&hidden.as_str()), "member must not see cipher in unassigned collection: {}", sync.body);
    }

    #[tokio::test]
    async fn read_only_member_cannot_edit_cipher() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("ReadOnly").await["id"].as_str().unwrap().to_string();
        let col =
            owner.get(&format!("/api/organizations/{org_id}/collections")).await.json()["data"].as_array().unwrap()[0]["id"].as_str().unwrap().to_string();
        let cipher_id = owner.create_org_cipher(&org_id, &col, "2.locked|mac").await["id"].as_str().unwrap().to_string();

        // Member granted read-only access to the collection.
        owner.add_org_member_scoped(&org_id, &member, &[(col.as_str(), true, false)]).await;

        // Can read...
        member.get(&format!("/api/ciphers/{cipher_id}")).await.assert_ok();

        // ...but cannot edit.
        let update = serde_json::json!({
            "type": 1,
            "name": "2.hacked|mac",
            "organizationId": org_id,
            "login": { "username": "2.u|mac", "password": "2.p|mac" },
            "lastKnownRevisionDate": null,
        });
        let resp = member.put(&format!("/api/ciphers/{cipher_id}"), update).await;
        assert!(resp.status >= 400, "read-only member should not edit cipher, got {}: {}", resp.status, resp.body);
    }

    // Flexible-collections `manage` must persist end-to-end: through the request DTO, the
    // collection_users column, the user_collection_auth view, and every response.
    #[tokio::test]
    async fn collection_manage_permission_round_trips() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("ManageOrg").await["id"].as_str().unwrap().to_string();
        let col = owner.create_org_collection(&org_id, "2.managed|mac").await;
        let member_id = owner.add_org_member_scoped(&org_id, &member, &[(col.as_str(), false, false)]).await;

        // Grant manage via the collection-users endpoint.
        owner
            .put(
                &format!("/api/organizations/{org_id}/collections/{col}/users"),
                json!([{ "id": member_id, "readOnly": false, "hidePasswords": false, "manage": true }]),
            )
            .await
            .assert_ok();

        // Owner's view: the collection's user list reports manage.
        let users = owner.get(&format!("/api/organizations/{org_id}/collections/{col}/users")).await;
        users.assert_ok();
        let entry = users.json().as_array().unwrap().iter().find(|u| u["id"] == member_id.to_string()).cloned().expect("member listed");
        assert_eq!(entry["manage"], true, "collection user list should report manage: {}", users.body);

        // Member's view: their own collection details carry manage (via user_collection_auth).
        let sync = member.get("/api/sync").await;
        let mine = sync.json()["collections"].as_array().unwrap().iter().find(|c| c["id"] == col).cloned().expect("member sees collection");
        assert_eq!(mine["manage"], true, "member's collection details should carry manage: {}", sync.body);

        // Revoking manage round-trips back to false.
        owner
            .put(
                &format!("/api/organizations/{org_id}/collections/{col}/users"),
                json!([{ "id": member_id, "readOnly": false, "hidePasswords": false, "manage": false }]),
            )
            .await
            .assert_ok();
        let sync2 = member.get("/api/sync").await;
        let mine2 = sync2.json()["collections"].as_array().unwrap().iter().find(|c| c["id"] == col).cloned().expect("member sees collection");
        assert_eq!(mine2["manage"], false, "manage should be revocable: {}", sync2.body);
    }

    #[tokio::test]
    async fn promote_member_to_admin() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Promote").await["id"].as_str().unwrap().to_string();
        let member_id = owner.add_org_member(&org_id, &member).await;

        let edit = json!({ "type": 1, "accessAll": true, "collections": null, "groups": null }); // Admin
        owner.put(&format!("/api/organizations/{org_id}/users/{member_id}"), edit).await.assert_ok();

        let got = owner.get(&format!("/api/organizations/{org_id}/users/{member_id}")).await;
        got.assert_ok();
        assert_eq!(got.json()["type"], 1, "member should be Admin: {}", got.body);
    }

    #[tokio::test]
    async fn revoke_and_restore_member() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("RevokeOrg").await["id"].as_str().unwrap().to_string();
        let member_id = owner.add_org_member(&org_id, &member).await;

        // Revoke → status -1.
        owner.put(&format!("/api/organizations/{org_id}/users/{member_id}/revoke"), json!({})).await.assert_ok();
        let revoked = owner.get(&format!("/api/organizations/{org_id}/users/{member_id}")).await;
        revoked.assert_ok();
        assert_eq!(revoked.json()["status"], -1, "member should be Revoked: {}", revoked.body);

        // Restore → status 2 (Confirmed).
        owner.put(&format!("/api/organizations/{org_id}/users/{member_id}/restore"), json!({})).await.assert_ok();
        let restored = owner.get(&format!("/api/organizations/{org_id}/users/{member_id}")).await;
        restored.assert_ok();
        assert_eq!(restored.json()["status"], 2, "member should be Confirmed again: {}", restored.body);
    }

    // Bitwarden dropped the Manager role from clients in favor of Custom (4). We fold
    // Custom into our internal Manager on input and report it back as Custom, so an
    // invite/edit with type 4 must be accepted (it previously 400'd) and round-trip as 4.
    #[tokio::test]
    async fn custom_role_round_trips_as_type_4() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("CustomRole").await["id"].as_str().unwrap().to_string();
        let member_id = member.user_id.unwrap();

        let invite = json!({ "emails": [member.email], "type": 4, "accessAll": false, "groups": [], "collections": [] });
        owner.post(&format!("/api/organizations/{org_id}/users/invite"), invite).await.assert_ok();
        let confirm = json!({ "key": "2.memberorgkey|mac" });
        owner.post(&format!("/api/organizations/{org_id}/users/{member_id}/confirm"), confirm).await.assert_ok();

        let got = owner.get(&format!("/api/organizations/{org_id}/users/{member_id}")).await;
        got.assert_ok();
        assert_eq!(got.json()["type"], 4, "custom member should be reported as type 4, not the internal Manager 3: {}", got.body);

        // Editing back down to a plain User (2) still works and reports 2.
        let edit = json!({ "type": 2, "accessAll": false, "groups": [], "collections": [] });
        owner.put(&format!("/api/organizations/{org_id}/users/{member_id}"), edit).await.assert_ok();
        let edited = owner.get(&format!("/api/organizations/{org_id}/users/{member_id}")).await;
        assert_eq!(edited.json()["type"], 2, "member should now be a plain User: {}", edited.body);
    }

    #[tokio::test]
    async fn remove_member_from_org() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("RemoveOrg").await["id"].as_str().unwrap().to_string();
        let member_id = owner.add_org_member(&org_id, &member).await;

        owner.delete(&format!("/api/organizations/{org_id}/users/{member_id}")).await.assert_ok();

        let after = owner.get(&format!("/api/organizations/{org_id}/users/{member_id}")).await;
        assert!(after.status >= 400, "removed member should not be found, got {}: {}", after.status, after.body);
    }

    #[tokio::test]
    async fn create_get_delete_group() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("Grouped").await["id"].as_str().unwrap().to_string();

        let body = json!({ "name": "Engineers", "accessAll": true, "externalId": null, "collections": [], "users": [] });
        let created = owner.post(&format!("/api/organizations/{org_id}/groups"), body).await;
        created.assert_ok();
        let group_id = created.json()["id"].as_str().expect("group id").to_string();

        // Get by id returns the group object.
        let got = owner.get(&format!("/api/organizations/{org_id}/groups/{group_id}")).await;
        got.assert_ok();
        assert_eq!(got.json()["object"], "group");
        assert_eq!(got.json()["id"], group_id);

        // Present in the group list.
        let list = owner.get(&format!("/api/organizations/{org_id}/groups")).await;
        list.assert_ok();
        let list_json = list.json();
        let ids: Vec<&str> = list_json["data"].as_array().unwrap().iter().filter_map(|g| g["id"].as_str()).collect();
        assert!(ids.contains(&group_id.as_str()), "created group not in list: {}", list.body);

        // Delete.
        owner.delete(&format!("/api/organizations/{org_id}/groups/{group_id}")).await.assert_ok();
        let after = owner.get(&format!("/api/organizations/{org_id}/groups/{group_id}")).await;
        assert!(after.status >= 400, "deleted group should be gone, got {}: {}", after.status, after.body);
    }

    #[tokio::test]
    async fn assign_member_to_group() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("GroupMembers").await["id"].as_str().unwrap().to_string();
        let member_id = owner.add_org_member(&org_id, &member).await;

        let body = json!({ "name": "Squad", "accessAll": true, "externalId": null, "collections": [], "users": [] });
        let group_id = owner.post(&format!("/api/organizations/{org_id}/groups"), body).await.json()["id"].as_str().unwrap().to_string();

        // Assign the member to the group.
        owner.put(&format!("/api/organizations/{org_id}/groups/{group_id}/users"), json!([member_id])).await.assert_ok();

        let users = owner.get(&format!("/api/organizations/{org_id}/groups/{group_id}/users")).await;
        users.assert_ok();
        assert!(users.body.contains(&member_id.to_string()), "member should be in group users: {}", users.body);
    }

    #[tokio::test]
    async fn enable_and_read_org_policy() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("Policies").await["id"].as_str().unwrap().to_string();

        // Enable the PasswordGenerator policy (type 2) — minimal side effects.
        let put = owner.put(&format!("/api/organizations/{org_id}/policies/2"), json!({ "enabled": true, "data": null })).await;
        put.assert_ok();
        assert_eq!(put.json()["enabled"], true);
        assert_eq!(put.json()["type"], 2);

        // Read it back.
        let got = owner.get(&format!("/api/organizations/{org_id}/policies/2")).await;
        got.assert_ok();
        assert_eq!(got.json()["enabled"], true, "policy should be enabled: {}", got.body);
    }

    #[tokio::test]
    async fn create_org_owned_cipher() {
        let client = TestClient::register_and_login().await;
        let org_id = client.create_org("Vault").await["id"].as_str().unwrap().to_string();

        // Collection the org was seeded with.
        let cols = client.get(&format!("/api/organizations/{org_id}/collections")).await;
        cols.assert_ok();
        let cols_json = cols.json();
        let col_id = cols_json["data"].as_array().unwrap()[0]["id"].as_str().unwrap().to_string();

        let body = serde_json::json!({
            "cipher": {
                "type": 1,
                "name": "2.orgitem|mac",
                "organizationId": org_id,
                "login": { "username": "2.u|mac", "password": "2.p|mac" },
                "lastKnownRevisionDate": null,
            },
            "collectionIds": [col_id],
        });
        let resp = client.post("/api/ciphers/create", body).await;
        resp.assert_ok();
        assert_eq!(resp.json()["organizationId"], org_id);
    }

    // --- collection CRUD ---------------------------------------------------

    #[tokio::test]
    async fn update_collection_name() {
        let client = TestClient::register_and_login().await;
        let org_id = client.create_org("ColUpd").await["id"].as_str().unwrap().to_string();
        let col_id = client.create_org_collection(&org_id, "2.old|mac").await;

        let upd = client.put(&format!("/api/organizations/{org_id}/collections/{col_id}"), json!({ "name": "2.new|mac", "groups": [], "users": [] })).await;
        upd.assert_ok();
        assert_eq!(upd.json()["name"], "2.new|mac");

        // Detail endpoint reflects the rename.
        let detail = client.get(&format!("/api/organizations/{org_id}/collections/{col_id}/details")).await;
        detail.assert_ok();
        assert_eq!(detail.json()["id"], col_id);
        assert_eq!(detail.json()["name"], "2.new|mac");
    }

    #[tokio::test]
    async fn delete_collection() {
        let client = TestClient::register_and_login().await;
        let org_id = client.create_org("ColDel").await["id"].as_str().unwrap().to_string();
        let col_id = client.create_org_collection(&org_id, "2.doomed|mac").await;

        client.delete(&format!("/api/organizations/{org_id}/collections/{col_id}")).await.assert_ok();

        let cols = client.get(&format!("/api/organizations/{org_id}/collections")).await;
        let ids: Vec<String> = cols.json()["data"].as_array().unwrap().iter().filter_map(|c| c["id"].as_str().map(String::from)).collect();
        assert!(!ids.contains(&col_id), "deleted collection should be gone: {}", cols.body);
    }

    #[tokio::test]
    async fn bulk_delete_collections() {
        let client = TestClient::register_and_login().await;
        let org_id = client.create_org("ColBulk").await["id"].as_str().unwrap().to_string();
        let c1 = client.create_org_collection(&org_id, "2.b1|mac").await;
        let c2 = client.create_org_collection(&org_id, "2.b2|mac").await;

        client.delete_json(&format!("/api/organizations/{org_id}/collections"), json!({ "ids": [c1, c2], "organizationId": org_id })).await.assert_ok();

        let cols = client.get(&format!("/api/organizations/{org_id}/collections")).await;
        let ids: Vec<String> = cols.json()["data"].as_array().unwrap().iter().filter_map(|c| c["id"].as_str().map(String::from)).collect();
        assert!(!ids.contains(&c1) && !ids.contains(&c2), "bulk-deleted collections should be gone: {}", cols.body);
    }

    #[tokio::test]
    async fn get_user_collections_lists_membership() {
        let client = TestClient::register_and_login().await;
        client.create_org("MyCols").await;

        let resp = client.get("/api/collections").await;
        resp.assert_ok();
        assert_eq!(resp.json()["object"], "list");
        assert!(!resp.json()["data"].as_array().unwrap().is_empty(), "owner should see the seed collection: {}", resp.body);
    }

    #[tokio::test]
    async fn collection_user_assignment() {
        let owner = TestClient::register_and_login().await;
        let bob = TestClient::register_and_login().await;
        let org_id = owner.create_org("ColUsers").await["id"].as_str().unwrap().to_string();
        let col_id = owner.create_org_collection(&org_id, "2.shared|mac").await;

        // Bob joins scoped to the collection, read-only.
        let bob_id = owner.add_org_member_scoped(&org_id, &bob, &[(col_id.as_str(), true, false)]).await;

        // He shows up in the collection's user list with readOnly = true.
        let users = owner.get(&format!("/api/organizations/{org_id}/collections/{col_id}/users")).await;
        users.assert_ok();
        let entry = users.json().as_array().unwrap().iter().find(|u| u["id"].as_str() == Some(&bob_id.to_string())).cloned();
        let entry = entry.unwrap_or_else(|| panic!("bob should be listed on the collection: {}", users.body));
        assert_eq!(entry["readOnly"], true);

        // Reassign him as read-write.
        owner
            .put(&format!("/api/organizations/{org_id}/collections/{col_id}/users"), json!([{ "id": bob_id, "readOnly": false, "hidePasswords": false }]))
            .await
            .assert_ok();
        let users = owner.get(&format!("/api/organizations/{org_id}/collections/{col_id}/users")).await;
        let entry = users.json().as_array().unwrap().iter().find(|u| u["id"].as_str() == Some(&bob_id.to_string())).cloned().unwrap();
        assert_eq!(entry["readOnly"], false, "reassignment should clear read-only: {}", users.body);

        // Remove him from the collection.
        owner.delete(&format!("/api/organizations/{org_id}/collections/{col_id}/user/{bob_id}")).await.assert_ok();
        let users = owner.get(&format!("/api/organizations/{org_id}/collections/{col_id}/users")).await;
        let present = users.json().as_array().unwrap().iter().any(|u| u["id"].as_str() == Some(&bob_id.to_string()));
        assert!(!present, "bob should be removed from the collection: {}", users.body);
    }

    // --- group CRUD --------------------------------------------------------

    /// Create a group in `org_id`, returning its id.
    async fn create_group(client: &TestClient, org_id: &str, name: &str) -> String {
        let resp = client
            .post(
                &format!("/api/organizations/{org_id}/groups"),
                json!({ "name": name, "accessAll": false, "externalId": null, "collections": [], "users": [] }),
            )
            .await;
        resp.assert_ok();
        resp.json()["id"].as_str().expect("group id").to_string()
    }

    #[tokio::test]
    async fn update_group() {
        let client = TestClient::register_and_login().await;
        let org_id = client.create_org("GrpUpd").await["id"].as_str().unwrap().to_string();
        let gid = create_group(&client, &org_id, "2.g|mac").await;

        let upd = client
            .put(
                &format!("/api/organizations/{org_id}/groups/{gid}"),
                json!({ "name": "2.g-renamed|mac", "accessAll": true, "externalId": null, "collections": [], "users": [] }),
            )
            .await;
        upd.assert_ok();
        assert_eq!(upd.json()["name"], "2.g-renamed|mac");
        assert_eq!(upd.json()["accessAll"], true);
    }

    #[tokio::test]
    async fn group_details_and_users() {
        let owner = TestClient::register_and_login().await;
        let bob = TestClient::register_and_login().await;
        let org_id = owner.create_org("GrpDetail").await["id"].as_str().unwrap().to_string();
        let col_id = owner.create_org_collection(&org_id, "2.gcol|mac").await;
        let bob_id = owner.add_org_member(&org_id, &bob).await;

        // Group with the collection and bob assigned.
        let create = owner
            .post(
                &format!("/api/organizations/{org_id}/groups"),
                json!({
                    "name": "2.grp|mac",
                    "accessAll": false,
                    "externalId": null,
                    "collections": [{ "id": col_id, "readOnly": false, "hidePasswords": false }],
                    "users": [bob_id],
                }),
            )
            .await;
        create.assert_ok();
        let gid = create.json()["id"].as_str().unwrap().to_string();

        // Group user list contains bob.
        let gu = owner.get(&format!("/api/organizations/{org_id}/groups/{gid}/users")).await;
        gu.assert_ok();
        let ids: Vec<String> = gu.json().as_array().unwrap().iter().filter_map(|v| v.as_str().map(String::from)).collect();
        assert!(ids.contains(&bob_id.to_string()), "group should include bob: {}", gu.body);

        // Group details expose the assigned collection.
        let det = owner.get(&format!("/api/organizations/{org_id}/groups/{gid}/details")).await;
        det.assert_ok();
        let cols: Vec<String> = det.json()["collections"].as_array().unwrap().iter().filter_map(|c| c["id"].as_str().map(String::from)).collect();
        assert!(cols.contains(&col_id), "group details should list the collection: {}", det.body);
    }

    #[tokio::test]
    async fn user_group_assignment() {
        let owner = TestClient::register_and_login().await;
        let bob = TestClient::register_and_login().await;
        let org_id = owner.create_org("UserGrps").await["id"].as_str().unwrap().to_string();
        let g1 = create_group(&owner, &org_id, "2.g1|mac").await;
        let g2 = create_group(&owner, &org_id, "2.g2|mac").await;
        let bob_id = owner.add_org_member(&org_id, &bob).await;

        owner.put(&format!("/api/organizations/{org_id}/users/{bob_id}/groups"), json!({ "groupIds": [g1, g2] })).await.assert_ok();

        let ug = owner.get(&format!("/api/organizations/{org_id}/users/{bob_id}/groups")).await;
        ug.assert_ok();
        let ids: Vec<String> = ug.json().as_array().unwrap().iter().filter_map(|v| v.as_str().map(String::from)).collect();
        assert!(ids.contains(&g1) && ids.contains(&g2), "user should belong to both groups: {}", ug.body);
    }

    #[tokio::test]
    async fn remove_user_from_group() {
        let owner = TestClient::register_and_login().await;
        let bob = TestClient::register_and_login().await;
        let org_id = owner.create_org("GrpRemove").await["id"].as_str().unwrap().to_string();
        let bob_id = owner.add_org_member(&org_id, &bob).await;

        let create = owner
            .post(
                &format!("/api/organizations/{org_id}/groups"),
                json!({ "name": "2.g|mac", "accessAll": false, "externalId": null, "collections": [], "users": [bob_id] }),
            )
            .await;
        create.assert_ok();
        let gid = create.json()["id"].as_str().unwrap().to_string();

        owner.delete(&format!("/api/organizations/{org_id}/groups/{gid}/users/{bob_id}")).await.assert_ok();

        let gu = owner.get(&format!("/api/organizations/{org_id}/groups/{gid}/users")).await;
        let present = gu.json().as_array().unwrap().iter().any(|v| v.as_str() == Some(&bob_id.to_string()));
        assert!(!present, "bob should be removed from the group: {}", gu.body);
    }

    #[tokio::test]
    async fn bulk_delete_groups() {
        let client = TestClient::register_and_login().await;
        let org_id = client.create_org("GrpBulk").await["id"].as_str().unwrap().to_string();
        let g1 = create_group(&client, &org_id, "2.bg1|mac").await;
        let g2 = create_group(&client, &org_id, "2.bg2|mac").await;

        client.delete_json(&format!("/api/organizations/{org_id}/groups"), json!({ "ids": [g1, g2] })).await.assert_ok();

        let groups = client.get(&format!("/api/organizations/{org_id}/groups")).await;
        let ids: Vec<String> = groups.json()["data"].as_array().unwrap().iter().filter_map(|g| g["id"].as_str().map(String::from)).collect();
        assert!(!ids.contains(&g1) && !ids.contains(&g2), "bulk-deleted groups should be gone: {}", groups.body);
    }

    // --- organization lifecycle -------------------------------------------

    #[tokio::test]
    async fn update_organization() {
        let client = TestClient::register_and_login().await;
        let org_id = client.create_org("Before").await["id"].as_str().unwrap().to_string();

        let upd = client.put(&format!("/api/organizations/{org_id}"), json!({ "name": "After", "billingEmail": client.email })).await;
        upd.assert_ok();
        assert_eq!(upd.json()["name"], "After");
    }

    #[tokio::test]
    async fn delete_organization() {
        let client = TestClient::register_and_login().await;
        let org_id = client.create_org("Temporary").await["id"].as_str().unwrap().to_string();

        // Wrong password is rejected.
        let bad = client.delete_json(&format!("/api/organizations/{org_id}"), json!({ "masterPasswordHash": "wrong" })).await;
        assert!(bad.status >= 400, "wrong password should be rejected, got {}: {}", bad.status, bad.body);

        client.delete_json(&format!("/api/organizations/{org_id}"), json!({ "masterPasswordHash": client.master_password_hash })).await.assert_ok();

        let got = client.get(&format!("/api/organizations/{org_id}")).await;
        assert!(got.status >= 400, "deleted org should be gone, got {}: {}", got.status, got.body);
    }

    #[tokio::test]
    async fn member_can_leave_but_last_owner_cannot() {
        let owner = TestClient::register_and_login().await;
        let bob = TestClient::register_and_login().await;
        let org_id = owner.create_org("Leavable").await["id"].as_str().unwrap().to_string();
        owner.add_org_member(&org_id, &bob).await;

        // Bob leaves and loses access.
        bob.post(&format!("/api/organizations/{org_id}/leave"), json!({})).await.assert_ok();
        let got = bob.get(&format!("/api/organizations/{org_id}")).await;
        assert!(got.status >= 400, "bob should lose access after leaving, got {}: {}", got.status, got.body);

        // The sole remaining owner may not leave.
        let solo = owner.post(&format!("/api/organizations/{org_id}/leave"), json!({})).await;
        assert!(solo.status >= 400, "last owner should not be able to leave, got {}: {}", solo.status, solo.body);
    }

    // --- bulk member operations -------------------------------------------

    // Regression: these bodies are read as untyped JSON and used to accept PascalCase only, so with
    // a current client confirming failed and bulk revoke/restore returned 200 without doing anything.
    #[tokio::test]
    async fn member_operations_accept_either_key_casing() {
        for (keys, id, key, ids) in [("keys", "id", "key", "ids"), ("Keys", "Id", "Key", "Ids")] {
            let owner = TestClient::register_and_login().await;
            let org = owner.create_org("casing-org").await;
            let org_id = org["id"].as_str().unwrap();
            let status = async |member: &TestClient| {
                let users = owner.get(&format!("/api/organizations/{org_id}/users")).await.json();
                let users = users["data"].as_array().unwrap().clone();
                users.iter().find(|u| u["userId"] == json!(member.user_id)).expect("member listed")["status"].as_i64().unwrap()
            };

            let (single, bulk) = (TestClient::register_and_login().await, TestClient::register_and_login().await);
            let invite = json!({ "emails": [single.email, bulk.email], "type": 2, "accessAll": true, "groups": [], "collections": null });
            owner.post(&format!("/api/organizations/{org_id}/users/invite"), invite).await.assert_ok();

            let (single_id, bulk_id) = (single.user_id.unwrap(), bulk.user_id.unwrap());
            owner.post(&format!("/api/organizations/{org_id}/users/{single_id}/confirm"), json!({ key: "2.k|mac" })).await.assert_ok();
            assert_eq!(status(&single).await, 2, "confirm with `{key}`");

            let body = json!({ keys: [{ id: bulk_id, key: "2.k|mac" }] });
            owner.post(&format!("/api/organizations/{org_id}/users/confirm"), body).await.assert_ok();
            assert_eq!(status(&bulk).await, 2, "bulk confirm with `{keys}`");

            owner.put(&format!("/api/organizations/{org_id}/users/revoke"), json!({ ids: [bulk_id] })).await.assert_ok();
            assert_eq!(status(&bulk).await, -1, "bulk revoke with `{ids}`");
            owner.put(&format!("/api/organizations/{org_id}/users/restore"), json!({ ids: [bulk_id] })).await.assert_ok();
            assert_eq!(status(&bulk).await, 2, "bulk restore with `{ids}`");
        }
    }

    #[tokio::test]
    async fn bulk_revoke_and_restore_members() {
        let owner = TestClient::register_and_login().await;
        let bob = TestClient::register_and_login().await;
        let carol = TestClient::register_and_login().await;
        let org_id = owner.create_org("BulkRevoke").await["id"].as_str().unwrap().to_string();
        let bob_id = owner.add_org_member(&org_id, &bob).await;
        let carol_id = owner.add_org_member(&org_id, &carol).await;

        // Bulk revoke. Note: this endpoint reads a PascalCase `Ids` field.
        owner.put(&format!("/api/organizations/{org_id}/users/revoke"), json!({ "ids": [bob_id, carol_id] })).await.assert_ok();
        for id in [bob_id, carol_id] {
            let m = owner.get(&format!("/api/organizations/{org_id}/users/{id}")).await;
            m.assert_ok();
            assert_eq!(m.json()["status"], -1, "member {id} should be revoked: {}", m.body);
        }

        // Bulk restore.
        owner.put(&format!("/api/organizations/{org_id}/users/restore"), json!({ "ids": [bob_id, carol_id] })).await.assert_ok();
        for id in [bob_id, carol_id] {
            let m = owner.get(&format!("/api/organizations/{org_id}/users/{id}")).await;
            m.assert_ok();
            assert_eq!(m.json()["status"], 2, "member {id} should be confirmed again: {}", m.body);
        }
    }

    #[tokio::test]
    async fn bulk_delete_members() {
        let owner = TestClient::register_and_login().await;
        let bob = TestClient::register_and_login().await;
        let carol = TestClient::register_and_login().await;
        let org_id = owner.create_org("BulkDelete").await["id"].as_str().unwrap().to_string();
        let bob_id = owner.add_org_member(&org_id, &bob).await;
        let carol_id = owner.add_org_member(&org_id, &carol).await;

        // This endpoint uses the lowercase `ids` field (OrgBulkIds).
        owner.delete_json(&format!("/api/organizations/{org_id}/users"), json!({ "ids": [bob_id, carol_id] })).await.assert_ok();

        for id in [bob_id, carol_id] {
            let after = owner.get(&format!("/api/organizations/{org_id}/users/{id}")).await;
            assert!(after.status >= 400, "member {id} should be removed, got {}: {}", after.status, after.body);
        }
    }

    #[tokio::test]
    async fn bulk_member_public_keys() {
        let owner = TestClient::register_and_login().await;
        let bob = TestClient::register_and_login().await;
        let org_id = owner.create_org("BulkKeys").await["id"].as_str().unwrap().to_string();
        let bob_id = owner.add_org_member(&org_id, &bob).await;

        let resp = owner.post(&format!("/api/organizations/{org_id}/users/public-keys"), json!({ "ids": [bob_id] })).await;
        resp.assert_ok();
        let j = resp.json();
        let entry = j["data"].as_array().unwrap().iter().find(|e| e["id"].as_str() == Some(&bob_id.to_string())).cloned();
        let entry = entry.unwrap_or_else(|| panic!("bob's public key should be returned: {}", resp.body));
        assert_eq!(entry["key"], bob.public_key);
    }

    #[tokio::test]
    async fn reinvite_confirmed_member_is_reported() {
        let owner = TestClient::register_and_login().await;
        let bob = TestClient::register_and_login().await;
        let org_id = owner.create_org("Reinvite").await["id"].as_str().unwrap().to_string();
        let bob_id = owner.add_org_member(&org_id, &bob).await;

        // The single endpoint errors outright (SMTP disabled in tests).
        let single = owner.post(&format!("/api/organizations/{org_id}/users/{bob_id}/reinvite"), json!({})).await;
        assert!(single.status >= 400, "reinvite should fail with SMTP disabled, got {}: {}", single.status, single.body);

        // The bulk endpoint returns 200 but reports the per-user error.
        let bulk = owner.post(&format!("/api/organizations/{org_id}/users/reinvite"), json!({ "ids": [bob_id] })).await;
        bulk.assert_ok();
        assert_eq!(bulk.json()["object"], "list");
        let err = bulk.json()["data"].as_array().unwrap()[0]["error"].as_str().unwrap_or("").to_string();
        assert!(!err.is_empty(), "bulk reinvite should carry a per-user error: {}", bulk.body);
    }

    // --- CVE-2025-24365: the org id in the path is authoritative -------------------

    #[tokio::test]
    async fn query_org_id_cannot_override_path_org_id() {
        // The attacker owns org A; the victim owns org B, which the attacker is not part of.
        let attacker = TestClient::register_and_login().await;
        let victim = TestClient::register_and_login().await;
        let org_a = attacker.create_org("Attacker").await["id"].as_str().unwrap().to_string();
        let org_b = victim.create_org("Victim").await["id"].as_str().unwrap().to_string();

        // A role check against A must not authorize acting on B.
        let users = attacker.get(&format!("/api/organizations/{org_b}/users?organizationId={org_a}")).await;
        assert!(users.status >= 400, "query org id must not override the path org id: {} {}", users.status, users.body);

        let del = attacker
            .delete_json(&format!("/api/organizations/{org_b}?organizationId={org_a}"), json!({ "masterPasswordHash": attacker.master_password_hash }))
            .await;
        assert!(del.status >= 400, "cross-org delete must be rejected: {} {}", del.status, del.body);

        // Org B still exists and is untouched.
        victim.get(&format!("/api/organizations/{org_b}")).await.assert_ok();
    }

    #[tokio::test]
    async fn org_import_uses_query_org_id() {
        // `/ciphers/import-organization` has no org path segment, so the query value is used.
        let owner = TestClient::register_and_login().await;
        let outsider = TestClient::register_and_login().await;
        let org_id = owner.create_org("Importer").await["id"].as_str().unwrap().to_string();

        let body = json!({ "ciphers": [], "collections": [{ "name": "2.imported|mac", "groups": [], "users": [] }], "collectionRelationships": [] });
        owner.post(&format!("/api/ciphers/import-organization?organizationId={org_id}"), body.clone()).await.assert_ok();

        let cols = owner.get(&format!("/api/organizations/{org_id}/collections")).await;
        cols.assert_ok();
        assert_eq!(cols.json()["data"].as_array().unwrap().len(), 2, "import should add a collection: {}", cols.body);

        // A non-member can't import into the org.
        let resp = outsider.post(&format!("/api/ciphers/import-organization?organizationId={org_id}"), body).await;
        assert!(resp.status >= 400, "non-member import must be rejected: {} {}", resp.status, resp.body);
    }

    // --- collection access requires a confirmed, non-revoked membership -------------

    #[tokio::test]
    async fn unconfirmed_member_has_no_collection_access() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Unconfirmed").await["id"].as_str().unwrap().to_string();
        let col = owner.create_org_collection(&org_id, "2.col|mac").await;
        let cipher_id = owner.create_org_cipher(&org_id, &col, "2.secret|mac").await["id"].as_str().unwrap().to_string();

        // Invite scoped to the collection (auto-accepted since mail is off) but never confirm.
        let invite = json!({ "emails": [member.email], "type": 2, "accessAll": false, "groups": [], "collections": [{ "id": col, "readOnly": false, "hidePasswords": false }] });
        owner.post(&format!("/api/organizations/{org_id}/users/invite"), invite).await.assert_ok();

        let resp = member.get(&format!("/api/ciphers/{cipher_id}")).await;
        assert!(resp.status >= 400, "accepted-but-unconfirmed member must not read org ciphers: {} {}", resp.status, resp.body);

        // The admin UI still shows the pending member's assigned collection.
        let member_id = member.user_id.unwrap();
        let details = owner.get(&format!("/api/organizations/{org_id}/users/{member_id}?includeCollections=true")).await;
        details.assert_ok();
        assert_eq!(details.json()["collections"].as_array().map(Vec::len), Some(1), "{}", details.body);
    }

    #[tokio::test]
    async fn revoked_member_loses_collection_access() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Revoked").await["id"].as_str().unwrap().to_string();
        let col = owner.create_org_collection(&org_id, "2.col|mac").await;
        let cipher_id = owner.create_org_cipher(&org_id, &col, "2.secret|mac").await["id"].as_str().unwrap().to_string();
        let member_id = owner.add_org_member_scoped(&org_id, &member, &[(col.as_str(), false, false)]).await;
        member.get(&format!("/api/ciphers/{cipher_id}")).await.assert_ok();

        owner.put(&format!("/api/organizations/{org_id}/users/{member_id}/revoke"), json!({})).await.assert_ok();
        let resp = member.get(&format!("/api/ciphers/{cipher_id}")).await;
        assert!(resp.status >= 400, "revoked member must not read org ciphers: {} {}", resp.status, resp.body);
    }

    #[tokio::test]
    async fn removed_member_assignments_are_deleted() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Removed").await["id"].as_str().unwrap().to_string();
        let col = owner.create_org_collection(&org_id, "2.col|mac").await;
        let cipher_id = owner.create_org_cipher(&org_id, &col, "2.secret|mac").await["id"].as_str().unwrap().to_string();
        let member_id = owner.add_org_member_scoped(&org_id, &member, &[(col.as_str(), false, false)]).await;

        owner.delete(&format!("/api/organizations/{org_id}/users/{member_id}")).await.assert_ok();

        // Re-invite with no collections and confirm: the old grant must not come back.
        owner.add_org_member_scoped(&org_id, &member, &[]).await;
        let resp = member.get(&format!("/api/ciphers/{cipher_id}")).await;
        assert!(resp.status >= 400, "stale collection grant resurfaced after re-invite: {} {}", resp.status, resp.body);
    }

    #[tokio::test]
    async fn editing_one_member_keeps_other_members_collections() {
        let owner = TestClient::register_and_login().await;
        let alice = TestClient::register_and_login().await;
        let bob = TestClient::register_and_login().await;
        let org_id = owner.create_org("Edit").await["id"].as_str().unwrap().to_string();
        let col = owner.create_org_collection(&org_id, "2.col|mac").await;
        let cipher_id = owner.create_org_cipher(&org_id, &col, "2.secret|mac").await["id"].as_str().unwrap().to_string();
        let alice_id = owner.add_org_member_scoped(&org_id, &alice, &[(col.as_str(), false, false)]).await;
        owner.add_org_member_scoped(&org_id, &bob, &[(col.as_str(), false, false)]).await;

        let edit = json!({ "type": 2, "accessAll": false, "groups": [], "collections": [{ "id": col, "readOnly": true, "hidePasswords": false }] });
        owner.put(&format!("/api/organizations/{org_id}/users/{alice_id}"), edit).await.assert_ok();

        bob.get(&format!("/api/ciphers/{cipher_id}")).await.assert_ok();
    }

    // --- CVE-2024-56335: group members/collections must belong to the org ----------

    async fn post_group_req(client: &TestClient, org_id: &str, cols: &[&str], users: &[uuid::Uuid]) -> crate::test_harness::TestResponse {
        let collections: Vec<serde_json::Value> = cols.iter().map(|c| json!({ "id": c, "readOnly": false, "hidePasswords": false })).collect();
        let body = json!({ "name": "group", "accessAll": false, "externalId": null, "collections": collections, "users": users });
        client.post(&format!("/api/organizations/{org_id}/groups"), body).await
    }

    #[tokio::test]
    async fn group_rejects_foreign_collections_and_members() {
        let attacker = TestClient::register_and_login().await;
        let victim = TestClient::register_and_login().await;
        let org_a = attacker.create_org("A").await["id"].as_str().unwrap().to_string();
        let org_b = victim.create_org("B").await["id"].as_str().unwrap().to_string();
        let col_a = attacker.create_org_collection(&org_a, "2.a|mac").await;
        let col_b = victim.create_org_collection(&org_b, "2.b|mac").await;
        let cipher_b = victim.create_org_cipher(&org_b, &col_b, "2.secret|mac").await["id"].as_str().unwrap().to_string();
        let attacker_id = attacker.user_id.unwrap();
        let victim_id = victim.user_id.unwrap();

        // Valid group: own collection + own member.
        post_group_req(&attacker, &org_a, &[&col_a], &[attacker_id]).await.assert_ok();

        // Another org's collection is rejected...
        let resp = post_group_req(&attacker, &org_a, &[&col_b], &[attacker_id]).await;
        assert!(resp.status >= 400, "foreign collection must be rejected: {} {}", resp.status, resp.body);
        // ...and so is a user who isn't a member of the org.
        let resp = post_group_req(&attacker, &org_a, &[&col_a], &[victim_id]).await;
        assert!(resp.status >= 400, "non-member must be rejected: {} {}", resp.status, resp.body);

        // The attacker never gains access to org B's cipher.
        let resp = attacker.get(&format!("/api/ciphers/{cipher_b}")).await;
        assert!(resp.status >= 400, "{} {}", resp.status, resp.body);
    }

    #[tokio::test]
    async fn put_group_is_scoped_to_org() {
        let attacker = TestClient::register_and_login().await;
        let victim = TestClient::register_and_login().await;
        let org_a = attacker.create_org("A").await["id"].as_str().unwrap().to_string();
        let org_b = victim.create_org("B").await["id"].as_str().unwrap().to_string();
        let col_b = victim.create_org_collection(&org_b, "2.b|mac").await;
        let group_b = post_group_req(&victim, &org_b, &[&col_b], &[victim.user_id.unwrap()]).await.json()["id"].as_str().unwrap().to_string();

        // Editing B's group through org A's path (where the attacker is Owner) is refused.
        let body = json!({ "name": "pwned", "accessAll": true, "externalId": null, "collections": [], "users": [attacker.user_id.unwrap()] });
        let resp = attacker.put(&format!("/api/organizations/{org_a}/groups/{group_b}"), body).await;
        assert!(resp.status >= 400, "foreign group edit must be rejected: {} {}", resp.status, resp.body);

        let users = victim.get(&format!("/api/organizations/{org_b}/groups/{group_b}/users")).await;
        users.assert_ok();
        assert_eq!(users.json(), json!([victim.user_id.unwrap()]), "victim's group must be untouched");
        let group = victim.get(&format!("/api/organizations/{org_b}/groups/{group_b}")).await;
        assert_eq!(group.json()["name"], "group");
    }

    #[tokio::test]
    async fn put_group_users_rejects_non_members() {
        let owner = TestClient::register_and_login().await;
        let outsider = TestClient::register_and_login().await;
        let org_id = owner.create_org("A").await["id"].as_str().unwrap().to_string();
        let group = post_group_req(&owner, &org_id, &[], &[]).await.json()["id"].as_str().unwrap().to_string();

        let resp = owner.put(&format!("/api/organizations/{org_id}/groups/{group}/users"), json!([outsider.user_id.unwrap()])).await;
        assert!(resp.status >= 400, "non-member must be rejected: {} {}", resp.status, resp.body);

        owner.put(&format!("/api/organizations/{org_id}/groups/{group}/users"), json!([owner.user_id.unwrap()])).await.assert_ok();
    }

    #[tokio::test]
    async fn invite_and_edit_member_reject_foreign_groups() {
        let attacker = TestClient::register_and_login().await;
        let victim = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_a = attacker.create_org("A").await["id"].as_str().unwrap().to_string();
        let org_b = victim.create_org("B").await["id"].as_str().unwrap().to_string();
        let group_b = post_group_req(&victim, &org_b, &[], &[]).await.json()["id"].as_str().unwrap().to_string();

        let invite = json!({ "emails": [member.email], "type": 2, "accessAll": false, "groups": [group_b], "collections": [] });
        let resp = attacker.post(&format!("/api/organizations/{org_a}/users/invite"), invite).await;
        assert!(resp.status >= 400, "invite with foreign group must be rejected: {} {}", resp.status, resp.body);

        let member_id = attacker.add_org_member_scoped(&org_a, &member, &[]).await;
        let edit = json!({ "type": 2, "accessAll": false, "groups": [group_b], "collections": [] });
        let resp = attacker.put(&format!("/api/organizations/{org_a}/users/{member_id}"), edit).await;
        assert!(resp.status >= 400, "edit with foreign group must be rejected: {} {}", resp.status, resp.body);

        let users = victim.get(&format!("/api/organizations/{org_b}/groups/{group_b}/users")).await;
        assert_eq!(users.json(), json!([]), "foreign group must stay empty");
    }

    #[tokio::test]
    async fn member_facing_org_endpoints() {
        let (owner, member, outsider) =
            (TestClient::register_and_login().await, TestClient::register_and_login().await, TestClient::register_and_login().await);
        let org = owner.create_org("member-org").await;
        let org_id = org["id"].as_str().unwrap();
        owner.add_org_member(org_id, &member).await;
        let url = |path: &str| format!("/api/organizations/{org_id}/{path}");

        let mini = member.get(&url("users/mini-details")).await;
        mini.assert_ok();
        let mini = mini.json();
        assert_eq!(mini["data"].as_array().unwrap().len(), 2);
        assert_eq!(mini["data"][0]["object"], "organizationUserUserMiniDetails");
        outsider.get(&url("users/mini-details")).await.assert_status(403);

        let status = member.get(&url("auto-enroll-status")).await;
        status.assert_ok();
        assert_eq!(status.json()["id"], org_id);
        assert_eq!(status.json()["resetPasswordEnabled"], false);
        outsider.get(&url("auto-enroll-status")).await.assert_status(404);

        // 404 until the policy is enabled, which is how clients tell there is none.
        member.get(&url("policies/master-password")).await.assert_status(404);
        owner.put(&url("policies/1"), json!({ "enabled": true, "type": 1, "data": { "minLength": 14 } })).await.assert_ok();
        let policy = member.get(&url("policies/master-password")).await;
        policy.assert_ok();
        assert_eq!(policy.json()["data"]["minLength"], 14);

        let groups = owner.get(&url("groups/details")).await;
        groups.assert_ok();
        assert_eq!(groups.json()["object"], "list");
    }

    // Regression: this used to answer unauthenticated requests, private key included.
    #[tokio::test]
    async fn org_public_key_is_for_members_and_omits_the_private_key() {
        let (owner, outsider) = (TestClient::register_and_login().await, TestClient::register_and_login().await);
        let org = owner.create_org("key-org").await;
        let org_id = org["id"].as_str().unwrap();

        for path in ["keys", "public-key"] {
            let url = format!("/api/organizations/{org_id}/{path}");
            let response = owner.get(&url).await;
            response.assert_ok();
            assert_eq!(response.json()["publicKey"], "orgpub");
            assert!(response.json().get("privateKey").is_none(), "must not expose the private key: {}", response.body);

            outsider.get(&url).await.assert_status(404);
            TestClient::new().await.get(&url).await.assert_status(401);
        }
    }

    // Regression: both ran a query with an invalid GROUP BY and always failed with a 500.
    #[tokio::test]
    async fn org_vault_and_export_list_ciphers() {
        let owner = TestClient::register_and_login().await;
        let org = owner.create_org("export-org").await;
        let org_id = org["id"].as_str().unwrap();
        let col = owner.create_org_collection(org_id, "2.col|mac").await;
        let cipher = owner.create_org_cipher(org_id, &col, "2.item|mac").await;

        let details = owner.get(&format!("/api/ciphers/organization-details?organizationId={org_id}")).await;
        details.assert_ok();
        assert_eq!(details.json()["data"][0]["id"], cipher["id"]);
        assert_eq!(details.json()["data"][0]["collectionIds"], json!([col]));

        let export = owner.get(&format!("/api/organizations/{org_id}/export")).await;
        export.assert_ok();
        assert!(export.body.contains(cipher["id"].as_str().unwrap()), "export must contain the cipher: {}", export.body);
    }

    #[tokio::test]
    async fn bulk_collection_access_adds_to_what_is_there() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("BulkAccess").await["id"].as_str().unwrap().to_string();
        let a = owner.create_org_collection(&org_id, "2.a|mac").await;
        let b = owner.create_org_collection(&org_id, "2.b|mac").await;
        let first = TestClient::register_and_login().await;
        let second = TestClient::register_and_login().await;
        owner.add_org_member_scoped(&org_id, &first, &[(&a, false, false)]).await;
        let second_id = owner.add_org_member_scoped(&org_id, &second, &[]).await;

        let url = format!("/api/organizations/{org_id}/collections/bulk-access");
        let access = json!({ "id": second_id, "readOnly": true, "hidePasswords": false, "manage": false });
        let body = json!({ "collectionIds": [a, b], "users": [access], "groups": [] });
        first.post(&url, body.clone()).await.assert_status(400);
        owner.post(&url, body).await.assert_ok();

        let names = |sync: serde_json::Value| sync["collections"].as_array().unwrap().len();
        assert_eq!(names(second.get("/api/sync").await.json()), 2);
        assert_eq!(names(first.get("/api/sync").await.json()), 1, "the access others had stays");

        // Nothing changes when one of the collections belongs to someone else.
        let stranger = TestClient::register_and_login().await;
        let other_org = stranger.create_org("Other").await["id"].as_str().unwrap().to_string();
        let foreign = stranger.create_org_collection(&other_org, "2.f|mac").await;
        let access = json!({ "id": second_id, "readOnly": false, "hidePasswords": false, "manage": false });
        owner.post(&url, json!({ "collectionIds": [a, foreign], "users": [access], "groups": [] })).await.assert_status(400);
        assert_eq!(names(second.get("/api/sync").await.json()), 2);
        assert!(second.get("/api/sync").await.json()["collections"].as_array().unwrap().iter().all(|c| c["readOnly"] == true));
    }

    #[tokio::test]
    async fn assigned_details_only_list_what_the_member_can_use() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("Assigned").await["id"].as_str().unwrap().to_string();
        let a = owner.create_org_collection(&org_id, "2.a|mac").await;
        let b = owner.create_org_collection(&org_id, "2.b|mac").await;
        let visible = owner.create_org_cipher(&org_id, &a, "2.visible|mac").await;
        owner.create_org_cipher(&org_id, &b, "2.invisible|mac").await;
        let member = TestClient::register_and_login().await;
        owner.add_org_member_scoped(&org_id, &member, &[(&a, false, false)]).await;

        let url = format!("/api/ciphers/organization-details/assigned?organizationId={org_id}");
        let assigned = member.get(&url).await;
        assigned.assert_ok();
        assert_eq!(assigned.json()["data"].as_array().unwrap().len(), 1);
        assert_eq!(assigned.json()["data"][0]["id"], visible["id"]);
        assert_eq!(owner.get(&url).await.json()["data"].as_array().unwrap().len(), 2);
        TestClient::register_and_login().await.get(&url).await.assert_status(404);
    }

    #[tokio::test]
    async fn restore_vnext_and_billing_metadata() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Vnext").await["id"].as_str().unwrap().to_string();
        let member_id = owner.add_org_member(&org_id, &member).await;

        owner.put(&format!("/api/organizations/{org_id}/users/{member_id}/revoke"), json!({})).await.assert_ok();
        let restore = format!("/api/organizations/{org_id}/users/{member_id}/restore/vnext");
        owner.put(&restore, json!({ "defaultUserCollectionName": "2.mine|mac" })).await.assert_ok();
        assert_eq!(owner.get(&format!("/api/organizations/{org_id}/users/{member_id}")).await.json()["status"], 2);

        owner.get(&format!("/api/organizations/{org_id}/billing/vnext/self-host/metadata")).await.assert_ok();
    }

    #[tokio::test]
    async fn revoke_self_needs_the_data_ownership_policy() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("RevokeSelf").await["id"].as_str().unwrap().to_string();
        let member_id = owner.add_org_member(&org_id, &member).await;
        let url = format!("/api/organizations/{org_id}/users/revoke-self");

        member.put(&url, json!(null)).await.assert_status(400);
        owner.put(&format!("/api/organizations/{org_id}/policies/5"), json!({ "enabled": true, "type": 5, "data": null })).await.assert_ok();
        owner.put(&url, json!(null)).await.assert_status(400);
        member.put(&url, json!(null)).await.assert_ok();
        assert_eq!(owner.get(&format!("/api/organizations/{org_id}/users/{member_id}")).await.json()["status"], -1);
    }

    #[tokio::test]
    async fn pending_v2_upgrades_are_rewrapped_once() {
        const KEY_ID: &str = "00112233445566778899aabbccddeeff";
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("V2Upgrades").await["id"].as_str().unwrap().to_string();
        let member_id = owner.add_org_member(&org_id, &member).await;
        let conn = crate::db::DB.get().await.unwrap();
        let set_pending = async || {
            conn.execute("UPDATE users SET key_id = $2 WHERE uuid = $1", &[&member_id, &KEY_ID]).await.unwrap();
            conn.execute(
                "UPDATE user_organizations SET reset_password_key = '4.old', v2_upgrade_token = $2 WHERE user_uuid = $1",
                &[&member_id, &json!({ "wrappedUserKey1": "2.one|mac", "wrappedUserKey2": "7.two" })],
            )
            .await
            .unwrap();
        };
        set_pending().await;
        let stored = async || crate::db::UserOrganization::get(&conn, member_id, org_id.parse().unwrap()).await.unwrap().unwrap().reset_password_key;

        let pending_url = format!("/api/organizations/{org_id}/users/keys/pending-v2-upgrades");
        let url = format!("/api/organizations/{org_id}/users/keys/v2-upgrades");
        member.get(&pending_url).await.assert_status(400);
        let pending = owner.get(&pending_url).await;
        pending.assert_ok();
        assert_eq!(pending.json()["data"].as_array().unwrap().len(), 1);
        let entry = pending.json()["data"][0].clone();
        assert_eq!(entry["organizationUserId"], json!(member_id));
        assert_eq!(entry["userKeyId"], KEY_ID);
        assert_eq!(entry["accountRecoveryKey"], "4.old");
        assert_eq!(entry["v2UpgradeToken"]["wrappedUserKey2"], "7.two");

        let upgrade =
            |key_id: &str, key: Option<&str>| json!({ "upgrades": [{ "organizationUserId": member_id, "userKeyId": key_id, "accountRecoveryKey": key }] });
        // The member rotated their key again in between: the new recovery key would wrap a stale one.
        owner.post(&url, upgrade("ffeeddccbbaa99887766554433221100", Some("4.stale"))).await.assert_ok();
        assert_eq!(stored().await.as_deref(), Some("4.old"));
        owner.post(&url, upgrade(KEY_ID, Some("4.new"))).await.assert_ok();
        assert_eq!(stored().await.as_deref(), Some("4.new"));
        assert_eq!(owner.get(&pending_url).await.json()["data"], json!([]));
        owner.post(&url, upgrade(KEY_ID, Some("4.replayed"))).await.assert_ok();
        assert_eq!(stored().await.as_deref(), Some("4.new"));

        set_pending().await;
        owner.post(&url, upgrade(KEY_ID, None)).await.assert_ok();
        assert_eq!(stored().await, None);
    }

    #[tokio::test]
    async fn organization_private_key_is_for_admins() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("PrivateKey").await["id"].as_str().unwrap().to_string();
        owner.add_org_member(&org_id, &member).await;
        let url = format!("/api/organizations/{org_id}/private-key");
        owner.get(&url).await.assert_ok();
        member.get(&url).await.assert_status(400);
    }

    // The web vault stopped sending `accessAll` for members and groups.
    #[tokio::test]
    async fn omitted_access_all_is_kept_but_not_across_roles() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("AccessAll").await["id"].as_str().unwrap().to_string();
        let member_id = owner.add_org_member(&org_id, &member).await;
        let url = format!("/api/organizations/{org_id}/users/{member_id}");
        let access_all = async || owner.get(&url).await.json()["accessAll"].clone();
        let edit = |atype: i32| json!({ "type": atype, "collections": [], "groups": [], "permissions": {} });

        owner.put(&url, json!({ "type": 2, "accessAll": true, "collections": [], "groups": [] })).await.assert_ok();
        owner.put(&url, edit(2)).await.assert_ok();
        assert_eq!(access_all().await, true);
        owner.put(&url, json!({ "type": 0, "accessAll": true, "collections": [], "groups": [] })).await.assert_ok();
        owner.put(&url, edit(2)).await.assert_ok();
        assert_eq!(access_all().await, false, "a demoted owner must not keep access to everything");
    }

    #[tokio::test]
    async fn group_without_access_all() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("Groups").await["id"].as_str().unwrap().to_string();
        let url = format!("/api/organizations/{org_id}/groups");
        let created = owner.post(&url, json!({ "name": "G", "collections": [], "users": [] })).await;
        created.assert_ok();
        assert_eq!(created.json()["accessAll"], false);

        let group = format!("{url}/{}", created.json()["id"].as_str().unwrap());
        owner.put(&group, json!({ "name": "G", "accessAll": true, "externalId": "ext", "collections": [], "users": [] })).await.assert_ok();
        let renamed = owner.put(&group, json!({ "name": "H", "collections": [], "users": [] })).await;
        renamed.assert_ok();
        assert_eq!(renamed.json()["name"], "H");
        assert_eq!(renamed.json()["accessAll"], true);
        assert_eq!(renamed.json()["externalId"], "ext");
    }

    // The items of a Bitwarden export carry the date of their last change.
    #[tokio::test]
    async fn exported_items_can_be_imported() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("Import").await["id"].as_str().unwrap().to_string();
        let cipher = |name: &str| {
            json!({
                "type": 2, "name": name, "secureNote": { "type": 0 }, "organizationId": null, "folderId": null,
                "lastKnownRevisionDate": "2024-01-02T03:04:05.678Z",
            })
        };

        let personal = json!({ "folders": [], "folderRelationships": [], "ciphers": [cipher("2.mine|mac")] });
        owner.post("/api/ciphers/import", personal).await.assert_ok();
        let shared =
            json!({ "collections": [{ "name": "2.col|mac" }], "collectionRelationships": [{ "key": 0, "value": 0 }], "ciphers": [cipher("2.ours|mac")] });
        owner.post(&format!("/api/ciphers/import-organization?organizationId={org_id}"), shared).await.assert_ok();

        let sync = owner.get("/api/sync").await.json();
        let mut names: Vec<_> = sync["ciphers"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
        names.sort_unstable();
        assert_eq!(names, ["2.mine|mac", "2.ours|mac"]);

        // Into a collection that is already there.
        let collection = sync["collections"].as_array().unwrap().iter().find(|c| c["name"] == "2.col|mac").unwrap();
        let import = |relation: usize| {
            json!({
                "collections": [{ "id": collection["id"], "name": "2.col|mac" }],
                "collectionRelationships": [{ "key": 0, "value": relation }],
                "ciphers": [cipher("2.more|mac")],
            })
        };
        let url = format!("/api/ciphers/import-organization?organizationId={org_id}");
        owner.post(&url, import(1)).await.assert_status(400);
        owner.post(&url, import(0)).await.assert_ok();
        let after = owner.get("/api/sync").await.json();
        assert_eq!(after["collections"].as_array().unwrap().len(), sync["collections"].as_array().unwrap().len());
        let more = after["ciphers"].as_array().unwrap().iter().find(|c| c["name"] == "2.more|mac").unwrap();
        assert_eq!(more["collectionIds"], json!([collection["id"]]));
    }

    #[tokio::test]
    async fn policy_can_be_wrapped() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("Policies").await["id"].as_str().unwrap().to_string();
        let url = format!("/api/organizations/{org_id}/policies/8");
        assert_eq!(owner.get(&format!("/api/organizations/{org_id}/domain")).await.json()["data"], json!([]));

        let wrapped = json!({ "policy": { "enabled": true, "data": { "autoEnrollEnabled": true } }, "metadata": null });
        owner.put(&url, wrapped).await.assert_ok();
        let policy = owner.get(&url).await.json();
        assert_eq!((&policy["enabled"], &policy["data"]["autoEnrollEnabled"]), (&json!(true), &json!(true)));
        // The web vault fails on any policy without one.
        let sync = owner.get("/api/sync").await.json();
        assert!(sync["policies"].as_array().unwrap().iter().all(|p| p["revisionDate"].is_string()), "{}", sync["policies"]);

        owner.put(&url, json!({ "enabled": false, "data": null })).await.assert_ok();
        assert_eq!(owner.get(&url).await.json()["enabled"], false);
    }

    /// Without mail there is no link to follow: whoever registers with the address is a member
    #[tokio::test]
    async fn invite_without_mail_and_without_an_account() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("Org").await["id"].as_str().unwrap().to_string();
        let mut invited = TestClient::new().await;
        let body = json!({ "emails": [invited.email], "type": 2, "collections": [], "groups": [], "accessAll": true });
        owner.post(&format!("/api/organizations/{org_id}/users/invite"), body).await.assert_ok();

        invited.register().await;
        invited.login().await;
        let members = owner.get(&format!("/api/organizations/{org_id}/users")).await.json();
        let member = members["data"].as_array().unwrap().iter().find(|m| m["email"] == invited.email).unwrap().clone();
        assert_eq!(member["status"], 1, "should only need confirming: {member}");
    }

    /// The import of the admin console for members, which old clients have
    #[tokio::test]
    async fn import_members() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Org").await["id"].as_str().unwrap().to_string();
        let import = async |deleted: bool| {
            let user = json!({ "email": member.email, "externalId": "x", "deleted": deleted });
            let body = json!({ "groups": [], "users": [user], "overwriteExisting": false });
            owner.post(&format!("/api/organizations/{org_id}/import"), body).await.assert_ok();
            owner.get(&format!("/api/organizations/{org_id}/users")).await.json()["data"].as_array().unwrap().len()
        };
        assert_eq!(import(false).await, 2);
        assert_eq!(import(false).await, 2);
        assert_eq!(import(true).await, 1);
    }

    /// The list of members is built in another way than a single member
    #[tokio::test]
    async fn member_list_matches_single_members() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        member.enable_totp().await;
        let org_id = owner.create_org("Org").await["id"].as_str().unwrap().to_string();
        let collection = owner.create_org_collection(&org_id, "2.col|mac").await;
        let member_id = owner.add_org_member_scoped(&org_id, &member, &[(&collection, true, true)]).await;
        let group = json!({ "name": "Group", "accessAll": false, "collections": [{ "id": collection, "readOnly": true, "hidePasswords": false, "manage": false }], "users": [member_id] });
        owner.post(&format!("/api/organizations/{org_id}/groups"), group).await.assert_ok();
        let query = "includeCollections=true&includeGroups=true";
        let list = owner.get(&format!("/api/organizations/{org_id}/users?{query}")).await.json();
        assert_eq!(list["data"].as_array().unwrap().len(), 2);
        for listed in list["data"].as_array().unwrap() {
            let single = owner.get(&format!("/api/organizations/{org_id}/users/{}?{query}", listed["id"].as_str().unwrap())).await;
            assert_eq!(*listed, single.json());
        }
        let listed = list["data"].as_array().unwrap().iter().find(|m| m["email"] == member.email).unwrap();
        assert_eq!(listed["twoFactorEnabled"], true);
        assert_eq!(listed["groups"].as_array().unwrap().len(), 1);
        assert_eq!(listed["collections"], json!([{ "id": collection, "readOnly": true, "hidePasswords": true, "manage": false }]));

        let details = owner.get(&format!("/api/organizations/{org_id}/collections/details")).await.json();
        let details = details["data"].as_array().unwrap().iter().find(|c| c["id"] == *collection).unwrap().clone();
        assert_eq!((details["groups"].as_array().unwrap().len(), &details["users"][0]["id"]), (1, &json!(member_id)), "{details}");
        assert_eq!((&details["unmanaged"], &details["type"]), (&json!(true), &json!(0)), "{details}");

        // Access through a group and one's own add up
        let own = json!([{ "id": collection, "readOnly": false, "hidePasswords": true, "manage": true }]);
        let body = json!({ "type": 4, "accessAll": false, "collections": own, "groups": [], "permissions": {} });
        owner.put(&format!("/api/organizations/{org_id}/users/{member_id}"), body).await.assert_ok();
        let single = owner.get(&format!("/api/organizations/{org_id}/users/{member_id}")).await.json();
        assert_eq!((&single["type"], single["permissions"].is_object()), (&json!(4), true), "{single}");
        let details = member.get(&format!("/api/organizations/{org_id}/collections/details")).await.json();
        let details = details["data"].as_array().unwrap().iter().find(|c| c["id"] == *collection).unwrap().clone();
        for (key, value) in [("assigned", true), ("readOnly", false), ("manage", true), ("unmanaged", false)] {
            assert_eq!(details[key], value, "{key}: {details}");
        }
    }

    /// Other names of routes, which old clients use
    #[tokio::test]
    async fn older_routes_of_an_organization() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let stranger = TestClient::register_and_login().await;
        let org_id = owner.create_org("Org").await["id"].as_str().unwrap().to_string();
        let org = format!("/api/organizations/{org_id}");
        let collection = owner.create_org_collection(&org_id, "2.col|mac").await;
        let user = owner.add_org_member_scoped(&org_id, &member, &[(&collection, false, false)]).await;
        let status = async || owner.get(&format!("{org}/users/{user}")).await.json()["status"].clone();

        for (off, on, body) in
            [(format!("{user}/deactivate"), format!("{user}/activate"), json!({})), ("deactivate".into(), "activate".into(), json!({ "ids": [user] }))]
        {
            owner.put(&format!("{org}/users/{off}"), body.clone()).await.assert_ok();
            assert_eq!(status().await, -1, "{off}");
            owner.put(&format!("{org}/users/{on}"), body).await.assert_ok();
            assert_eq!(status().await, 2, "{on}");
        }

        let has_collection = async || member.get("/api/sync").await.json()["collections"].as_array().unwrap().iter().any(|c| c["id"] == *collection);
        assert!(has_collection().await);
        owner.post(&format!("{org}/collections/{collection}/delete-user/{user}"), json!(null)).await.assert_ok();
        assert!(!has_collection().await);

        let in_groups = async || owner.get(&format!("{org}/users/{user}/groups")).await.json().as_array().unwrap().len();
        let body = json!({ "name": "G", "accessAll": false, "collections": [], "users": [user] });
        let group = owner.post(&format!("{org}/groups"), body).await.json()["id"].as_str().unwrap().to_string();
        assert_eq!(in_groups().await, 1);
        owner.post(&format!("{org}/groups/{group}/delete-user/{user}"), json!(null)).await.assert_ok();
        assert_eq!(in_groups().await, 0);
        owner.put(&format!("{org}/users/{user}/groups"), json!({ "groupIds": [group] })).await.assert_ok();
        assert_eq!(in_groups().await, 1);
        owner.delete(&format!("{org}/groups/{group}/user/{user}")).await.assert_ok();
        assert_eq!(in_groups().await, 0);
        owner.post(&format!("{org}/groups/{group}/delete"), json!(null)).await.assert_ok();
        assert_eq!(owner.get(&format!("{org}/groups")).await.json()["data"], json!([]));

        assert_eq!(member.get(&format!("{org}/public-key")).await.json()["publicKey"], "orgpub");
        assert_eq!(member.get(&format!("{org}/auto-enroll-status")).await.json()["resetPasswordEnabled"], false);
        for path in ["public-key", "auto-enroll-status"] {
            stranger.get(&format!("{org}/{path}")).await.assert_status(404);
        }
        member.get(&format!("{org}/policies/master-password")).await.assert_status(404);
        owner.put(&format!("{org}/policies/1"), json!({ "type": 1, "enabled": true, "data": { "minLength": 12 } })).await.assert_ok();
        assert_eq!(member.get(&format!("{org}/policies/master-password")).await.json()["data"]["minLength"], 12);
        assert_eq!(owner.get(&format!("{org}/policies/invited-user?userId={user}")).await.json()["data"].as_array().unwrap().len(), 1);
        member.get(&format!("{org}/policies/invited-user?userId={user}")).await.assert_status(400);
        for path in ["tax", "billing/vnext/warnings"] {
            owner.get(&format!("{org}/{path}")).await.assert_ok();
        }

        let password = json!({ "masterPasswordHash": owner.master_password_hash });
        let key = owner.post(&format!("{org}/api-key"), password.clone()).await.json()["apiKey"].clone();
        let rotated = owner.post(&format!("{org}/rotate-api-key"), password.clone()).await.json()["apiKey"].clone();
        assert!(key.is_string() && rotated.is_string() && key != rotated);
        member.post(&format!("{org}/api-key"), json!({ "masterPasswordHash": member.master_password_hash })).await.assert_status(400);

        owner.post(&format!("{org}/collections/{collection}/delete"), json!({ "id": collection, "orgId": org_id })).await.assert_ok();
        owner.get(&format!("{org}/collections/{collection}/details")).await.assert_status(400);
        owner.post(&format!("{org}/users/{user}/delete"), json!(null)).await.assert_ok();
        assert_eq!(member.get("/api/sync").await.json()["profile"]["organizations"], json!([]));
        owner.post(&format!("{org}/delete"), json!({ "masterPasswordHash": "wrong" })).await.assert_status(400);
        owner.post(&format!("{org}/delete"), password).await.assert_ok();
        assert_eq!(owner.get("/api/sync").await.json()["profile"]["organizations"], json!([]));
    }

    /// Keys are added once, to an organization from before they existed
    #[tokio::test]
    async fn organization_keys_are_set_once() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("Org").await["id"].as_str().unwrap().to_string();
        let keys = json!({ "encryptedPrivateKey": "2.new|mac", "publicKey": "newpub" });
        let url = format!("/api/organizations/{org_id}/keys");
        owner.post(&url, keys.clone()).await.assert_status(400);
        let id = org_id.parse::<uuid::Uuid>().unwrap();
        owner.sql("UPDATE organizations SET private_key = NULL, public_key = NULL WHERE uuid = $1", &[&id]).await;
        owner.post(&url, keys).await.assert_ok();
        assert_eq!(owner.get(&format!("/api/organizations/{org_id}/public-key")).await.json()["publicKey"], "newpub");
    }

    // --- Revoked and unconfirmed members ------------------------------------

    const MEMBER_STATE: &str = "UPDATE user_organizations SET atype = $2, status = $3, revoked = $4 WHERE user_uuid = $1";

    #[tokio::test]
    async fn a_revoked_owner_is_no_other_owner() {
        let owner = TestClient::register_and_login().await;
        let second = TestClient::register_and_login().await;
        let org_id = owner.create_org("Owners").await["id"].as_str().unwrap().to_string();
        let second_id = owner.add_org_member(&org_id, &second).await;
        let owner_id = owner.user_id.unwrap();
        owner.sql(MEMBER_STATE, &[&second_id, &0, &2, &true]).await;

        let org = format!("/api/organizations/{org_id}");
        owner.post(&format!("{org}/leave"), json!({})).await.assert_status(400);
        let demote = json!({ "type": 2, "accessAll": true, "collections": [], "groups": [] });
        owner.put(&format!("{org}/users/{owner_id}"), demote).await.assert_status(400);
        owner.delete(&format!("{org}/users/{owner_id}")).await.assert_status(400);

        // The revoked one is not needed, and can be removed
        owner.delete(&format!("{org}/users/{second_id}")).await.assert_ok();
        owner.get(&org).await.assert_ok();
    }

    #[tokio::test]
    async fn revoked_members_get_neither_the_organization_nor_its_key() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Gone").await["id"].as_str().unwrap().to_string();
        let member_id = owner.add_org_member(&org_id, &member).await;
        let organizations = async || member.get("/api/sync").await.json()["profile"]["organizations"].as_array().unwrap().len();
        assert_eq!(organizations().await, 1);
        owner.put(&format!("/api/organizations/{org_id}/users/{member_id}/revoke"), json!({})).await.assert_ok();
        assert_eq!(organizations().await, 0);
    }

    #[tokio::test]
    async fn only_confirmed_members_enroll_for_account_recovery() {
        let owner = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Enroll").await["id"].as_str().unwrap().to_string();
        let member_id = owner.add_org_member(&org_id, &member).await;
        owner.sql(MEMBER_STATE, &[&member_id, &2, &1, &false]).await;
        let url = format!("/api/organizations/{org_id}/users/{member_id}/reset-password-enrollment");
        let body = json!({ "resetPasswordKey": "4.key", "masterPasswordHash": member.master_password_hash });
        let refused = member.put(&url, body).await;
        refused.assert_status(400);
        assert!(refused.body.contains("isn't member"), "{}", refused.body);
    }

    #[tokio::test]
    async fn managers_only_change_collections_they_manage() {
        let owner = TestClient::register_and_login().await;
        let manager = TestClient::register_and_login().await;
        let org_id = owner.create_org("Managed").await["id"].as_str().unwrap().to_string();
        let managed = owner.create_org_collection(&org_id, "2.managed|mac").await;
        let readable = owner.create_org_collection(&org_id, "2.readable|mac").await;
        let writable = owner.create_org_collection(&org_id, "2.writable|mac").await;
        let user = manager.user_id.unwrap();
        owner.add_org_member_scoped(&org_id, &manager, &[(&managed, false, false)]).await;
        let access = |id: &str, read_only: bool, manage: bool| json!({ "id": id, "readOnly": read_only, "hidePasswords": false, "manage": manage });
        let collections = [access(&managed, false, true), access(&readable, true, false), access(&writable, false, false)];
        let member = json!({ "type": 3, "accessAll": false, "collections": collections, "groups": [] });
        owner.put(&format!("/api/organizations/{org_id}/users/{user}"), member).await.assert_ok();
        manager.sql("UPDATE user_organizations SET atype = 3, access_all = false WHERE user_uuid = $1", &[&user]).await;

        let org = format!("/api/organizations/{org_id}/collections");
        let rename = || json!({ "name": "2.renamed|mac", "groups": [], "users": [access(&user.to_string(), false, true)] });
        for collection in [&readable, &writable] {
            assert!(manager.put(&format!("{org}/{collection}"), rename()).await.status >= 400);
            assert!(manager.put(&format!("{org}/{collection}/users"), json!([access(&user.to_string(), false, true)])).await.status >= 400);
            assert!(manager.delete(&format!("{org}/{collection}")).await.status >= 400);
            assert!(manager.delete_json(&org, json!({ "ids": [collection], "organizationId": org_id })).await.status >= 400);
            assert!(manager.delete(&format!("{org}/{collection}/user/{user}")).await.status >= 400);
        }
        assert_eq!(owner.get(&org).await.json()["data"].as_array().unwrap().iter().filter(|c| c["name"] == "2.renamed|mac").count(), 0);
        manager.put(&format!("{org}/{managed}"), rename()).await.assert_ok();
        manager.delete(&format!("{org}/{managed}")).await.assert_ok();
    }

    #[tokio::test]
    async fn directory_import_keeps_the_rules_of_member_removal() {
        let owner = TestClient::register_and_login().await;
        let admin = TestClient::register_and_login().await;
        let member = TestClient::register_and_login().await;
        let org_id = owner.create_org("Directory").await["id"].as_str().unwrap().to_string();
        let admin_id = owner.add_org_member(&org_id, &admin).await;
        let member_id = owner.add_org_member(&org_id, &member).await;
        owner.sql(MEMBER_STATE, &[&admin_id, &1, &2, &false]).await;

        let import = |email: &str, deleted: bool| {
            json!({
                "groups": [],
                "users": [{ "email": email, "externalId": "x", "deleted": deleted }],
                "overwriteExisting": !deleted,
            })
        };
        let url = format!("/api/organizations/{org_id}/import");
        admin.post(&url, import(&owner.email, true)).await.assert_status(400);
        owner.get(&format!("/api/organizations/{org_id}")).await.assert_ok();

        // The directory may write addresses in another case
        admin.post(&url, import(&member.email.to_uppercase(), false)).await.assert_ok();
        owner.get(&format!("/api/organizations/{org_id}/users/{member_id}")).await.assert_ok();
        admin.post(&url, import(&member.email, true)).await.assert_ok();
        owner.get(&format!("/api/organizations/{org_id}/users/{member_id}")).await.assert_status(400);
    }

    #[tokio::test]
    async fn invitations_are_accepted_by_the_invited_account() {
        let owner = TestClient::register_and_login().await;
        let invited = TestClient::register_and_login().await;
        let org_id = owner.create_org("Invited").await["id"].as_str().unwrap().to_string();
        let user = owner.add_org_member(&org_id, &invited).await;
        owner.sql(MEMBER_STATE, &[&user, &2, &0, &false]).await;

        let claims = crate::auth::generate_invite_claims(user, invited.email.clone(), Some(org_id.parse().unwrap()), Some(owner.email.clone()));
        let body = json!({ "token": crate::auth::encode_jwt(&claims) });
        let url = format!("/api/organizations/{org_id}/users/{user}/accept");
        TestClient::new().await.post(&url, body.clone()).await.assert_status(401);
        TestClient::register_and_login().await.post(&url, body.clone()).await.assert_status(400);
        invited.post(&url, body).await.assert_ok();
    }

    #[tokio::test]
    async fn organization_import_ignores_the_organization_of_the_export() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("Target").await["id"].as_str().unwrap().to_string();
        let body = json!({
            "collections": [{ "name": "2.col|mac" }],
            "ciphers": [{ "type": 1, "name": "2.no-org|mac", "login": {} }],
            "collectionRelationships": [{ "key": 0, "value": 0 }],
        });
        owner.post(&format!("/api/ciphers/import-organization?organizationId={org_id}"), body).await.assert_ok();
        let sync = owner.get("/api/sync").await.json();
        let item = sync["ciphers"].as_array().unwrap().iter().find(|c| c["name"] == "2.no-org|mac").expect("imported item");
        assert_eq!(item["organizationId"], org_id);
    }
}
