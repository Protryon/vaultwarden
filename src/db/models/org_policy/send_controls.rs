//! The `SendControls` policy (21) absorbs the older `DisableSend` (6) and `SendOptions` (7).
//!
//! Newer web vaults only offer the new one, other clients may only know the old ones. Like Bitwarden, we
//! keep the three in sync, so each client finds the rules in the policy that it knows.
//!
//! Ref: `SendControlsSyncPolicyEvent`, `DisableSendSyncPolicyEvent` and `SendOptionsSyncPolicyEvent`

use axol::{ErrorExt, Result};
use chrono::Duration;
use log::error;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{OrgPolicyType, OrganizationPolicy, SendOptionsPolicyData};
use crate::db::{Conn, Send, SendType};

// Bitwarden's `SendWhoCanAccessType`
const ACCESS_PASSWORD: i32 = 1;
const ACCESS_SPECIFIC_PEOPLE: i32 = 2;

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
struct SendControlsPolicyData {
    disable_send: bool,
    disable_hide_email: bool,
    who_can_access: Option<i32>,
    allowed_domains: Option<String>,
    deletion_hours: Option<i32>,
    allowed_send_types: Option<Vec<i32>>,
}

impl SendControlsPolicyData {
    fn parse(data: Value) -> Result<Self> {
        let data = match serde_json::from_value::<Option<Self>>(data) {
            Ok(data) => data.unwrap_or_default(),
            Err(e) => err!(format!("Invalid Send policy data: {e}")),
        };
        if data.who_can_access.is_some_and(|access| !(0..=ACCESS_SPECIFIC_PEOPLE).contains(&access)) {
            err!("Invalid access type for Sends")
        }
        if data.allowed_domains.is_some() && data.who_can_access != Some(ACCESS_SPECIFIC_PEOPLE) {
            err!("Allowed domains can only be set when the required access type is set to specific people")
        }
        if data.deletion_hours.is_some_and(|hours| hours < 1) {
            err!("The maximum lifetime of a Send has to be at least one hour")
        }
        // Clients may also list a type that we don't have.
        if data.allowed_send_types.as_ref().is_some_and(|types| !types.iter().any(|t| *t == SendType::Text as i32 || *t == SendType::File as i32)) {
            err!("The allowed Send types have to include Text or File")
        }
        Ok(data)
    }

    fn check(&self, send: &Send) -> Result<()> {
        if self.disable_send {
            err!("Due to an Enterprise Policy, you are only able to delete an existing Send.")
        }
        if self.disable_hide_email && send.hide_email.unwrap_or(false) {
            err!("Due to an Enterprise Policy, you are not allowed to hide your email address from recipients when creating or editing a Send.")
        }
        match self.who_can_access {
            Some(ACCESS_PASSWORD) if send.password_hash.is_none() => err!("Due to an Enterprise Policy, your Sends must be protected by a password."),
            Some(ACCESS_SPECIFIC_PEOPLE) => err!("Due to an Enterprise Policy, your Sends need email verification, which this server doesn't support."),
            _ => {}
        }
        if self.allowed_send_types.as_ref().is_some_and(|types| !types.contains(&(send.atype as i32))) {
            err!("Due to an Enterprise Policy, you can't use this type of Send.")
        }
        // Bitwarden also allows a minute of difference between the clocks.
        if let Some(hours) = self.deletion_hours
            && send.deletion_date - send.creation_date > Duration::hours(hours.into()) + Duration::minutes(1)
        {
            err!(format!("Due to an Enterprise Policy, your Sends must be deleted within {hours} hours of their creation."))
        }
        Ok(())
    }
}

impl OrganizationPolicy {
    /// The data was checked when it was saved. If it is unreadable anyway, Sends are blocked rather than unrestricted.
    fn send_controls(&self) -> SendControlsPolicyData {
        SendControlsPolicyData::parse(self.data.clone()).unwrap_or_else(|_| {
            error!("Invalid data in the Send policy {}, blocking Sends", self.uuid);
            SendControlsPolicyData {
                disable_send: true,
                ..Default::default()
            }
        })
    }

    /// Whether `DisableSend` and the option of `SendOptions` are on.
    fn legacy_send_options(policies: &[Self]) -> (bool, bool) {
        let enabled = |atype| policies.iter().find(|p| p.atype == atype && p.enabled);
        let hide_email = enabled(OrgPolicyType::SendOptions)
            .and_then(|p| serde_json::from_value::<SendOptionsPolicyData>(p.data.clone()).ok())
            .is_some_and(|options| options.disable_hide_email);
        (enabled(OrgPolicyType::DisableSend).is_some(), hide_email)
    }

    /// Checks the data of a `SendControls` policy that is about to be saved.
    pub fn validate_send_controls(enabled: bool, data: Option<Value>) -> Result<Value> {
        let data = SendControlsPolicyData::parse(data.unwrap_or(Value::Null))?;
        if enabled && data.who_can_access == Some(ACCESS_SPECIFIC_PEOPLE) {
            err!("Sends with email verification are not supported, so they can't be required")
        }
        serde_json::to_value(data).ise()
    }

    /// Until `SendControls` is saved for the first time, the older policies decide what an editor should show.
    /// Otherwise the next save would turn those off.
    pub fn add_send_controls(organization_uuid: Uuid, policies: &mut Vec<Self>) {
        if policies.iter().any(|p| p.atype == OrgPolicyType::SendControls) {
            return;
        }
        let (disable_send, disable_hide_email) = Self::legacy_send_options(policies);
        let data = SendControlsPolicyData {
            disable_send,
            disable_hide_email,
            ..Default::default()
        };
        let mut policy = Self::new(organization_uuid, OrgPolicyType::SendControls, json!(data));
        policy.enabled = disable_send || disable_hide_email;
        policies.push(policy);
    }

    /// Carries a Send policy that was just saved over into the others.
    pub async fn sync_send_policies(&self, conn: &Conn) -> Result<()> {
        if !matches!(self.atype, OrgPolicyType::DisableSend | OrgPolicyType::SendOptions | OrgPolicyType::SendControls) {
            return Ok(());
        }
        let mut policies = Self::find_by_org(conn, self.organization_uuid).await?;

        if self.atype == OrgPolicyType::SendControls {
            let controls = self.send_controls();
            let mut take_or_new = |atype| match policies.iter().position(|p| p.atype == atype) {
                Some(i) => policies.swap_remove(i),
                None => Self::new(self.organization_uuid, atype, Value::Null),
            };
            let mut disable_send = take_or_new(OrgPolicyType::DisableSend);
            disable_send.enabled = self.enabled && controls.disable_send;
            disable_send.save(conn).await?;

            let mut options = take_or_new(OrgPolicyType::SendOptions);
            options.enabled = self.enabled && controls.disable_hide_email;
            options.data = json!({ "disableHideEmail": controls.disable_hide_email });
            options.save(conn).await?;
            return Ok(());
        }

        let (disable_send, disable_hide_email) = Self::legacy_send_options(&policies);
        Self::add_send_controls(self.organization_uuid, &mut policies);
        for mut policy in policies.into_iter().filter(|p| p.atype == OrgPolicyType::SendControls) {
            let mut controls = policy.send_controls();
            controls.disable_send = disable_send;
            controls.disable_hide_email = disable_hide_email;
            // Turning an older policy off doesn't lift the restrictions that only the new one has.
            policy.enabled |= disable_send || disable_hide_email;
            policy.data = json!(controls);
            policy.save(conn).await?;
        }
        Ok(())
    }

    /// Checks a Send that is about to be saved against `SendControls`. Owners and admins of an organization are
    /// exempt from its policy.
    pub async fn check_send_controls(conn: &Conn, user_uuid: Uuid, send: &Send) -> Result<()> {
        let policies = conn
            .query(
                r"
                SELECT op.*
                FROM organization_policies op
                INNER JOIN user_organizations uo ON uo.organization_uuid = op.organization_uuid
                WHERE uo.user_uuid = $1 AND uo.status IN (1, 2) AND NOT uo.revoked AND uo.atype NOT IN (0, 1) AND op.atype = $2 AND op.enabled
                ",
                &[&user_uuid, &(OrgPolicyType::SendControls as i32)],
            )
            .await
            .ise()?;
        for policy in policies {
            Self::from(policy).send_controls().check(send)?;
        }
        Ok(())
    }
}
