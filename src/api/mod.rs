mod admin;
pub mod core;
mod icons;
pub mod identity;
mod notifications;
mod web;

mod log_client_error;

use std::time::Duration;

use axol::{Logger, RealIp, Result, Router, trace::Trace};
use log::{error, info};
use serde::Deserialize;

use crate::{
    CONFIG,
    util::{app_headers, build_cors},
};

pub use crate::api::notifications::{LogOutReason, UpdateType, ws_anonymous_subscriptions, ws_users};

pub(crate) fn route() -> Router {
    let mut api = web::route(Router::new())
        .nest("/notifications", notifications::route())
        .nest("/icons", icons::route())
        .nest("/identity", identity::route())
        .nest("/admin", admin::route())
        .nest("/api", core::route())
        .post("/events/collect", core::post_events_collect);
    if !CONFIG.advanced.ip_header.is_empty() {
        api = api.request_hook_direct("/", RealIp(CONFIG.advanced.ip_header.clone()));
    }
    api = api.late_response_hook("/", app_headers).plugin("/", build_cors()).plugin("/", Logger::default()).plugin("/", log_client_error::LogClientError);
    if CONFIG.opentelemetry.is_some() {
        api = api.plugin("/", Trace::default());
    }
    api
}

pub async fn run_api_server() {
    tokio::spawn(async move {
        async fn run() -> anyhow::Result<()> {
            info!("Listening on {}", CONFIG.settings.api_bind);
            axol::Server::bind(CONFIG.settings.api_bind, route()).await?.serve().await?;
            Ok(())
        }
        loop {
            if let Err(e) = run().await {
                error!("failed to start api server: {:?}", e);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .unwrap();
}

// Common structs representing JSON data received
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordData {
    #[serde(alias = "MasterPasswordHash")]
    pub master_password_hash: Option<String>,
}
