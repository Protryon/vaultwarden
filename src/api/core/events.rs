use axol::prelude::*;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    CONFIG,
    auth::{Headers, OrgAdminHeaders},
    db::{Cipher, DB, Event, EventType, UserOrgStatus, UserOrganization},
    events::{log_event, log_user_event},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventRange {
    start: Option<DateTime<Utc>>,
    end: Option<DateTime<Utc>>,
    continuation_token: Option<DateTime<Utc>>,
}

impl EventRange {
    /// The `(start, end)` to query. Both bounds are optional and default to the last 30 days.
    // Upstream: ApiHelpers.GetDateRange
    fn bounds(&self) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
        let mut end = self.end.unwrap_or_else(Utc::now);
        let mut start = self.start.unwrap_or_else(|| end - Duration::days(30));
        if start > end {
            std::mem::swap(&mut start, &mut end);
        }
        if end - start > Duration::days(367) {
            err!("Date range must be < 367 days.")
        }
        // Pages run newest to oldest, so the next page ends where the previous one stopped.
        Ok((start, self.continuation_token.unwrap_or(end)))
    }
}

// Upstream: https://github.com/bitwarden/server/blob/9ecf69d9cabce732cf2c57976dd9afa5728578fb/src/Api/Controllers/EventsController.cs#LL84C35-L84C41
pub async fn get_org_events(Path(org_uuid): Path<Uuid>, Query(data): Query<EventRange>, headers: OrgAdminHeaders) -> Result<Json<Value>> {
    if org_uuid != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Return an empty vec when we org events are disabled.
    // This prevents client errors
    let events_json: Vec<Value> = if !CONFIG.settings.org_events_enabled {
        Vec::with_capacity(0)
    } else {
        let conn = DB.get().await.ise()?;
        let (start_date, end_date) = data.bounds()?;

        Event::find_by_organization(&conn, org_uuid, start_date, end_date).await?.iter().map(|e| e.to_json()).collect()
    };

    Ok(Json(json!({
        "data": events_json,
        "object": "list",
        "continuationToken": get_continuation_token(&events_json),
    })))
}

pub async fn get_cipher_events(Path(cipher_uuid): Path<Uuid>, Query(data): Query<EventRange>, headers: Headers) -> Result<Json<Value>> {
    // Return an empty vec when we org events are disabled.
    // This prevents client errors
    let events_json: Vec<Value> = if !CONFIG.settings.org_events_enabled {
        Vec::with_capacity(0)
    } else {
        let mut events_json = Vec::with_capacity(0);
        let conn = DB.get().await.ise()?;
        if UserOrganization::user_has_ge_admin_access_to_cipher(&conn, headers.user.uuid, cipher_uuid).await? {
            let (start_date, end_date) = data.bounds()?;

            events_json = Event::find_by_cipher(&conn, cipher_uuid, start_date, end_date).await?.iter().map(|e| e.to_json()).collect()
        }
        events_json
    };

    Ok(Json(json!({
        "data": events_json,
        "object": "list",
        "continuationToken": get_continuation_token(&events_json),
    })))
}

#[derive(Deserialize)]
pub struct GetUserEventsQuery {
    org_uuid: Uuid,
    user_id: Uuid,
}

pub async fn get_user_events(Path(path): Path<GetUserEventsQuery>, Query(data): Query<EventRange>, headers: OrgAdminHeaders) -> Result<Json<Value>> {
    if path.org_uuid != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Return an empty vec when we org events are disabled.
    // This prevents client errors
    let events_json: Vec<Value> = if !CONFIG.settings.org_events_enabled {
        Vec::with_capacity(0)
    } else {
        let (start_date, end_date) = data.bounds()?;
        let conn = DB.get().await.ise()?;

        Event::find_by_organization_and_user(&conn, path.org_uuid, path.user_id, start_date, end_date).await?.iter().map(|e| e.to_json()).collect()
    };

    Ok(Json(json!({
        "data": events_json,
        "object": "list",
        "continuationToken": get_continuation_token(&events_json),
    })))
}

fn get_continuation_token(events_json: &[Value]) -> Option<&str> {
    // When the length of the vec equals the max page_size there probably is more data
    // When it is less, then all events are loaded.
    if events_json.len() as i64 == Event::PAGE_SIZE {
        if let Some(last_event) = events_json.last() {
            last_event["date"].as_str()
        } else {
            None
        }
    } else {
        None
    }
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct EventCollection {
    // Mandatory
    #[serde(deserialize_with = "lenient_event_type")]
    r#type: EventType,
    date: DateTime<Utc>,

    // Optional
    cipher_id: Option<Uuid>,
    organization_id: Option<Uuid>,
}

// Clients push whatever event types their version knows about. A type this server
// doesn't have a variant for must not fail the whole batch (`serde_repr` has no
// catch-all), so map unrecognized values to `Unknown` and skip them individually.
fn lenient_event_type<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<EventType, D::Error> {
    let raw = i32::deserialize(deserializer)?;
    Ok(EventType::from_repr(raw).unwrap_or(EventType::Unknown))
}

// Upstream:
// https://github.com/bitwarden/server/blob/8a22c0479e987e756ce7412c48a732f9002f0a2d/src/Events/Controllers/CollectController.cs
// https://github.com/bitwarden/server/blob/8a22c0479e987e756ce7412c48a732f9002f0a2d/src/Core/Services/Implementations/EventService.cs
pub async fn post_events_collect(headers: Headers, data: Json<Vec<EventCollection>>) -> Result<()> {
    if !CONFIG.settings.org_events_enabled {
        return Ok(());
    }
    let mut conn = DB.get().await.ise()?;

    for event in data.iter() {
        // Skip events whose type this server doesn't recognize (see lenient_event_type).
        if matches!(event.r#type, EventType::Unknown) {
            continue;
        }
        match event.r#type as i32 {
            1000..=1099 => {
                log_user_event(event.r#type, headers.user.uuid, headers.device.atype, event.date, headers.ip, &mut conn).await?;
            }
            1600..=1699 => {
                if let Some(org_uuid) = event.organization_id
                    && UserOrganization::get(&conn, headers.user.uuid, org_uuid).await?.is_some_and(|m| m.has_status(UserOrgStatus::Confirmed))
                {
                    log_event(event.r#type, org_uuid, org_uuid, headers.user.uuid, headers.device.atype, event.date, headers.ip, &conn).await?;
                }
            }
            _ => {
                if let Some(cipher_uuid) = event.cipher_id
                    && let Some(cipher) = Cipher::get_for_user(&conn, headers.user.uuid, cipher_uuid).await?
                    && let Some(org_uuid) = cipher.organization_uuid
                {
                    log_event(event.r#type, cipher_uuid, org_uuid, headers.user.uuid, headers.device.atype, event.date, headers.ip, &conn).await?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, SecondsFormat, Utc};
    use serde_json::json;

    use crate::test_harness::TestClient;

    /// A `?start=..&end=..` range bracketing "now", for the event query endpoints.
    fn range_query() -> String {
        let start = (Utc::now() - Duration::days(1)).to_rfc3339_opts(SecondsFormat::Secs, true);
        let end = (Utc::now() + Duration::days(1)).to_rfc3339_opts(SecondsFormat::Secs, true);
        format!("?start={start}&end={end}")
    }

    /// A fresh owner + org + an org-owned cipher whose creation logs a
    /// `CipherCreated` (1100) event tied to the org, cipher, and acting user.
    async fn org_with_cipher() -> (TestClient, String, String) {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("Events").await["id"].as_str().unwrap().to_string();
        let cols = owner.get(&format!("/api/organizations/{org_id}/collections")).await;
        let col_id = cols.json()["data"].as_array().unwrap()[0]["id"].as_str().unwrap().to_string();
        let cipher_id = owner.create_org_cipher(&org_id, &col_id, "2.evented|mac").await["id"].as_str().unwrap().to_string();
        (owner, org_id, cipher_id)
    }

    #[tokio::test]
    async fn org_events_lists_logged_actions() {
        let (owner, org_id, _cipher_id) = org_with_cipher().await;

        let resp = owner.get(&format!("/api/organizations/{org_id}/events{}", range_query())).await;
        resp.assert_ok();
        assert_eq!(resp.json()["object"], "list");
        let types: Vec<i64> = resp.json()["data"].as_array().unwrap().iter().filter_map(|e| e["type"].as_i64()).collect();
        assert!(types.contains(&1100), "org events should include CipherCreated (1100): {}", resp.body);
    }

    #[tokio::test]
    async fn event_range_is_optional_and_bounded() {
        let (owner, org_id, cipher_id) = org_with_cipher().await;
        let day = |offset: i64| (Utc::now() + Duration::days(offset)).to_rfc3339_opts(SecondsFormat::Secs, true);

        for base in [format!("/api/organizations/{org_id}/events"), format!("/api/ciphers/{cipher_id}/events")] {
            // No range covers the last 30 days; a reversed one is put the right way round.
            for query in [String::new(), format!("?start={}", day(-1)), format!("?start={}&end={}", day(1), day(-1))] {
                let resp = owner.get(&format!("{base}{query}")).await;
                resp.assert_ok();
                let events = resp.json();
                assert!(events["data"].as_array().unwrap().iter().any(|e| e["type"] == 1100), "{base}{query}: {}", resp.body);
            }

            // Only an end date: the window is the 30 days before it, which excludes today.
            let resp = owner.get(&format!("{base}?end={}", day(-5))).await;
            resp.assert_ok();
            assert_eq!(resp.json()["data"], json!([]), "{base}: {}", resp.body);

            owner.get(&format!("{base}?start={}&end={}", day(-400), day(0))).await.assert_status(400);
        }
    }

    #[tokio::test]
    async fn cipher_events_lists_its_events() {
        let (owner, _org_id, cipher_id) = org_with_cipher().await;

        let resp = owner.get(&format!("/api/ciphers/{cipher_id}/events{}", range_query())).await;
        resp.assert_ok();
        let types: Vec<i64> = resp.json()["data"].as_array().unwrap().iter().filter_map(|e| e["type"].as_i64()).collect();
        assert!(types.contains(&1100), "cipher events should include CipherCreated (1100): {}", resp.body);
    }

    #[tokio::test]
    async fn user_events_lists_acting_user_events() {
        // Exercises find_by_organization_and_user, which matches on act_user_uuid.
        let (owner, org_id, _cipher_id) = org_with_cipher().await;
        let owner_id = owner.user_id.unwrap();

        let resp = owner.get(&format!("/api/organizations/{org_id}/users/{owner_id}/events{}", range_query())).await;
        resp.assert_ok();
        assert!(!resp.json()["data"].as_array().unwrap().is_empty(), "user events should include the owner's actions: {}", resp.body);
    }

    // A membership has no id of its own in this fork — it is keyed by (user, org) — so the
    // membership id on the wire is the user's uuid, the same value the member list reports as
    // `id`. Org-scoped events must carry it as `organizationUserId` so the client can attribute
    // a row to a member.
    #[tokio::test]
    async fn org_events_carry_the_membership_id() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("Attribution").await["id"].as_str().unwrap().to_string();
        let owner_id = owner.user_id.unwrap().to_string();
        let date = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

        // A user event (1007, client-exported vault) is fanned out to a row per org.
        owner.post("/events/collect", json!([{ "type": 1007, "date": date }])).await.assert_ok();

        // The member list keys members by the same id the event log reports.
        let members = owner.get(&format!("/api/organizations/{org_id}/users")).await;
        let member_id = members.json()["data"].as_array().unwrap()[0]["id"].as_str().unwrap().to_string();
        assert_eq!(member_id, owner_id, "member id should be the user uuid");

        let resp = owner.get(&format!("/api/organizations/{org_id}/events{}", range_query())).await;
        resp.assert_ok();
        let exported = resp.json()["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["type"].as_i64() == Some(1007))
            .cloned()
            .unwrap_or_else(|| panic!("exported-vault event (1007) should be logged for the org: {}", resp.body));
        assert_eq!(exported["organizationUserId"].as_str(), Some(member_id.as_str()), "org event should name the acting membership: {exported}");
        assert_eq!(exported["userId"].as_str(), Some(owner_id.as_str()), "org event should name the user: {exported}");

        // Events with no membership subject leave the field null rather than reusing some
        // other id: a cipher event names the acting user, not a member.
        let cols = owner.get(&format!("/api/organizations/{org_id}/collections")).await;
        let col_id = cols.json()["data"].as_array().unwrap()[0]["id"].as_str().unwrap().to_string();
        owner.create_org_cipher(&org_id, &col_id, "2.attributed|mac").await;

        let resp = owner.get(&format!("/api/organizations/{org_id}/events{}", range_query())).await;
        let created = resp.json()["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["type"].as_i64() == Some(1100))
            .cloned()
            .unwrap_or_else(|| panic!("CipherCreated (1100) should be logged: {}", resp.body));
        assert!(created["organizationUserId"].is_null(), "cipher event names no membership: {created}");
        assert_eq!(created["actingUserId"].as_str(), Some(owner_id.as_str()), "cipher event should name the acting user: {created}");
    }

    #[tokio::test]
    async fn collect_client_event_is_recorded() {
        let (owner, _org_id, cipher_id) = org_with_cipher().await;
        let date = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

        // A client-side "viewed" event (1107) for the org cipher, pushed via collect.
        owner.post("/events/collect", json!([{ "type": 1107, "date": date, "cipherId": cipher_id }])).await.assert_ok();

        let resp = owner.get(&format!("/api/ciphers/{cipher_id}/events{}", range_query())).await;
        resp.assert_ok();
        let types: Vec<i64> = resp.json()["data"].as_array().unwrap().iter().filter_map(|e| e["type"].as_i64()).collect();
        assert!(types.contains(&1107), "collected client-viewed event (1107) should be recorded: {}", resp.body);
    }

    // A batch containing an event type this server doesn't know must not 400 the whole
    // batch; the recognized events are still recorded and the unknown one is skipped.
    #[tokio::test]
    async fn collect_tolerates_unknown_event_type() {
        let (owner, _org_id, cipher_id) = org_with_cipher().await;
        let date = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

        // 1119 (Cipher_ClientCopiedBankAccountNumber) is a newer known type; 99999 is unknown.
        let batch = json!([
            { "type": 1119, "date": date, "cipherId": cipher_id },
            { "type": 99999, "date": date, "cipherId": cipher_id },
        ]);
        owner.post("/events/collect", batch).await.assert_ok();

        let resp = owner.get(&format!("/api/ciphers/{cipher_id}/events{}", range_query())).await;
        resp.assert_ok();
        let types: Vec<i64> = resp.json()["data"].as_array().unwrap().iter().filter_map(|e| e["type"].as_i64()).collect();
        assert!(types.contains(&1119), "newer known event (1119) should be recorded alongside an unknown one: {}", resp.body);
        assert!(!types.contains(&99999), "unknown event type should be skipped, not stored: {}", resp.body);
    }

    #[tokio::test]
    async fn org_events_require_admin() {
        let owner = TestClient::register_and_login().await;
        let outsider = TestClient::register_and_login().await;
        let org_id = owner.create_org("Locked").await["id"].as_str().unwrap().to_string();

        let resp = outsider.get(&format!("/api/organizations/{org_id}/events{}", range_query())).await;
        assert!(resp.status >= 400, "non-admin should not read org events, got {}: {}", resp.status, resp.body);
    }

    #[tokio::test]
    async fn deletions_stay_in_the_log() {
        let owner = TestClient::register_and_login().await;
        let org_id = owner.create_org("Org").await["id"].as_str().unwrap().to_string();
        let org = format!("/api/organizations/{org_id}");
        let collection = owner.create_org_collection(&org_id, "2.col|mac").await;
        let item = owner.create_org_cipher(&org_id, &collection, "2.item|mac").await["id"].as_str().unwrap().to_string();
        let group = json!({ "name": "G", "accessAll": false, "collections": [], "users": [] });
        let group = owner.post(&format!("{org}/groups"), group).await.json()["id"].as_str().unwrap().to_string();

        owner.delete(&format!("/api/ciphers/{item}")).await.assert_ok();
        owner.delete(&format!("{org}/collections/{collection}")).await.assert_ok();
        owner.delete(&format!("{org}/groups/{group}")).await.assert_ok();

        let log = owner.get(&format!("{org}/events")).await.json();
        let log = log["data"].as_array().unwrap();
        // Created and deleted
        for (key, id, types) in [("cipherId", &item, [1100, 1102]), ("collectionId", &collection, [1300, 1302]), ("groupId", &group, [1400, 1402])] {
            for atype in types {
                assert!(log.iter().any(|e| e["type"] == atype && e[key] == **id), "{key} {atype}: {log:?}");
            }
        }
    }

    #[tokio::test]
    async fn outsiders_cannot_report_events() {
        let (owner, org_id, cipher_id) = org_with_cipher().await;
        let report = |date: &str| json!([{ "type": 1107, "cipherId": cipher_id, "date": date }, { "type": 1602, "organizationId": org_id, "date": date }]);
        let count = async || {
            let events = owner.get(&format!("/api/organizations/{org_id}/events{}", range_query())).await.json();
            let types: Vec<i64> = events["data"].as_array().unwrap().iter().filter_map(|e| e["type"].as_i64()).collect();
            types.iter().filter(|t| [1107, 1602].contains(t)).count()
        };
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        TestClient::register_and_login().await.post("/events/collect", report(&now)).await.assert_ok();
        assert_eq!(count().await, 0);
        owner.post("/events/collect", report(&now)).await.assert_ok();
        assert_eq!(count().await, 2);
    }
}
