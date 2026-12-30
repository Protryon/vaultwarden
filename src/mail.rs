use std::{net::IpAddr, str::FromStr};

use axol::{Error, Result};
use chrono::{DateTime, Utc};
use log::debug;
use percent_encoding::{NON_ALPHANUMERIC, percent_encode};

use crate::config::{PUBLIC_NO_TRAILING_SLASH, SMTP_IMAGE_SRC, SmtpSecurity};
use lettre::{
    Address, AsyncSmtpTransport, AsyncTransport, Tokio1Executor,
    message::{Attachment, Body, Mailbox, Message, MultiPart, SinglePart},
    transport::smtp::authentication::Credentials,
    transport::smtp::client::{Tls, TlsParameters},
    transport::smtp::extension::ClientId,
};
use serde_json::json;
use std::time::Duration;
use uuid::Uuid;

use crate::{
    CONFIG,
    auth::{encode_jwt, generate_delete_claims, generate_emergency_access_invite_claims, generate_invite_claims, generate_verify_email_claims},
    db::{Device, User, device_type_name},
};

lazy_static::lazy_static! {
    static ref SMTP_TRANSPORT: Option<AsyncSmtpTransport<Tokio1Executor>> = {
        let Some(smtp) = &CONFIG.smtp else {
            return None
        };

        let port = smtp.port.unwrap_or(match smtp.security {
            SmtpSecurity::Starttls | SmtpSecurity::Off => 587,
            SmtpSecurity::ForceTls => 465,
        });

        let smtp_client = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.host)
            .port(port)
            .timeout(Some(Duration::from_secs(smtp.timeout)));

        // Determine security
        let smtp_client = match smtp.security {
            SmtpSecurity::Off => smtp_client,
            _ => {
                let mut tls_parameters = TlsParameters::builder(smtp.host.clone());
                if smtp.accept_invalid_hostnames {
                    tls_parameters = tls_parameters.dangerous_accept_invalid_hostnames(true);
                }
                if smtp.accept_invalid_certs {
                    tls_parameters = tls_parameters.dangerous_accept_invalid_certs(true);
                }
                let tls_parameters = tls_parameters.build().unwrap();

                if smtp.security == SmtpSecurity::ForceTls {
                    smtp_client.tls(Tls::Wrapper(tls_parameters))
                } else {
                    smtp_client.tls(Tls::Required(tls_parameters))
                }
            },
        };

        let smtp_client = match (&smtp.username, &smtp.password) {
            (Some(user), Some(pass)) => smtp_client.credentials(Credentials::new(user.clone(), pass.clone())),
            _ => smtp_client,
        };

        let smtp_client = match &smtp.helo_name {
            Some(helo_name) => smtp_client.hello_name(ClientId::Domain(helo_name.clone())),
            None => smtp_client,
        };

        Some(smtp_client.build())
    };
}

fn get_text(template_name: &'static str, data: serde_json::Value) -> Result<(String, String, String)> {
    let (subject_html, body_html) = get_template(&format!("{template_name}.html"), &data)?;
    let (_subject_text, body_text) = get_template(template_name, &data)?;
    Ok((subject_html, body_html, body_text))
}

fn get_template(template_name: &str, data: &serde_json::Value) -> Result<(String, String)> {
    let text = crate::templates::render_template(template_name, data)?;
    let mut text_split = text.split("<!---------------->");

    let subject = match text_split.next() {
        Some(s) => s.trim().to_string(),
        None => err!("Template doesn't contain subject"),
    };

    let body = match text_split.next() {
        Some(s) => s.trim().to_string(),
        None => err!("Template doesn't contain body"),
    };

    Ok((subject, body))
}

pub async fn send_password_hint(address: &str, hint: Option<String>) -> Result<()> {
    let template_name = if hint.is_some() {
        "email/pw_hint_some"
    } else {
        "email/pw_hint_none"
    };

    let (subject, body_html, body_text) = get_text(
        template_name,
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "hint": hint,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_delete_account(address: &str, uuid: Uuid) -> Result<()> {
    let claims = generate_delete_claims(uuid.to_string());
    let delete_token = encode_jwt(&claims);

    let (subject, body_html, body_text) = get_text(
        "email/delete_account",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "user_id": uuid,
            "email": percent_encode(address.as_bytes(), NON_ALPHANUMERIC).to_string(),
            "token": delete_token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_verify_email(address: &str, uuid: Uuid) -> Result<()> {
    let claims = generate_verify_email_claims(uuid.to_string());
    let verify_email_token = encode_jwt(&claims);

    let (subject, body_html, body_text) = get_text(
        "email/verify_email",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "user_id": uuid,
            "email": percent_encode(address.as_bytes(), NON_ALPHANUMERIC).to_string(),
            "token": verify_email_token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_register_verify_email(email: &str, token: &str) -> Result<()> {
    let mut query = url::Url::parse("https://query.builder").unwrap();
    // Without `fromEmail` the web vault does not check the token before it asks for a password
    query.query_pairs_mut().append_pair("email", email).append_pair("token", token).append_pair("fromEmail", "true");
    let query_string = match query.query() {
        Some(q) => q,
        None => err!("Failed to build verify URL query parameters"),
    };

    let (subject, body_html, body_text) = get_text(
        "email/register_verify_email",
        json!({
            // Anchor `#` must precede the query so the SPA router picks it up.
            "url": format!("{}/#/finish-signup/?{query_string}", *PUBLIC_NO_TRAILING_SLASH),
            "img_src": &*SMTP_IMAGE_SRC,
            "email": email,
        }),
    )?;

    send_email(email, &subject, body_html, body_text).await
}

pub async fn send_welcome(address: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/welcome",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_welcome_must_verify(address: &str, uuid: Uuid) -> Result<()> {
    let claims = generate_verify_email_claims(uuid.to_string());
    let verify_email_token = encode_jwt(&claims);

    let (subject, body_html, body_text) = get_text(
        "email/welcome_must_verify",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "user_id": uuid,
            "token": verify_email_token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_2fa_removed_from_org(address: &str, org_name: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/send_2fa_removed_from_org",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "org_name": org_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_single_org_removed_from_org(address: &str, org_name: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/send_single_org_removed_from_org",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "org_name": org_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

/// The link in an invitation: `route` of the web vault with its query. The anchor has to come before
/// the query, for the web vault's router to see it.
fn invite_url(route: &str, params: &[(&str, &str)]) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(params).finish();
    format!("{}/#/{route}/?{query}", *PUBLIC_NO_TRAILING_SLASH)
}

/// `org_id` is None for an invitation to the server itself.
pub async fn send_invite(user: &User, org_id: Option<Uuid>, org_name: &str, invited_by_email: Option<String>) -> Result<()> {
    let claims = generate_invite_claims(user.uuid, user.email.clone(), org_id, invited_by_email);

    let (subject, body_html, body_text) = get_text(
        "email/send_org_invite",
        json!({
            "url": org_invite_url(user, org_id, org_name, &encode_jwt(&claims)),
            "img_src": &*SMTP_IMAGE_SRC,
            "org_name": org_name,
        }),
    )?;

    send_email(&user.email, &subject, body_html, body_text).await
}

fn org_invite_url(user: &User, org_id: Option<Uuid>, org_name: &str, token: &str) -> String {
    let org_id = org_id.unwrap_or_default().to_string();
    let mut params = vec![
        ("email", user.email.as_str()),
        ("organizationName", org_name),
        ("organizationId", &org_id),
        ("token", token),
        // The web vault refuses the invitation when one of these two is missing.
        ("initOrganization", "false"),
        (
            "orgUserHasExistingUser",
            if user.private_key.is_some() {
                "true"
            } else {
                "false"
            },
        ),
    ];
    let user_id = user.uuid.to_string();
    params.push(("organizationUserId", &user_id));
    if CONFIG.sso.as_ref().is_some_and(|sso| sso.force_sso) {
        params.push(("orgSsoIdentifier", &org_id));
    }
    invite_url("accept-organization", &params)
}

pub async fn send_emergency_access_invite(address: &str, uuid: Uuid, emer_id: Uuid, grantor_name: &str, grantor_email: &str) -> Result<()> {
    let claims =
        generate_emergency_access_invite_claims(uuid.to_string(), String::from(address), emer_id, String::from(grantor_name), String::from(grantor_email));
    let params = [("id", &*emer_id.to_string()), ("name", grantor_name), ("email", address), ("token", &encode_jwt(&claims))];

    let (subject, body_html, body_text) = get_text(
        "email/send_emergency_access_invite",
        json!({
            "url": invite_url("accept-emergency", &params),
            "img_src": &*SMTP_IMAGE_SRC,
            "grantor_name": grantor_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_invite_accepted(address: &str, grantee_email: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_invite_accepted",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "grantee_email": grantee_email,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_invite_confirmed(address: &str, grantor_name: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_invite_confirmed",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "grantor_name": grantor_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_approved(address: &str, grantor_name: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_approved",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "grantor_name": grantor_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_initiated(address: &str, grantee_name: &str, atype: &str, wait_time_days: &i32) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_initiated",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "grantee_name": grantee_name,
            "atype": atype,
            "wait_time_days": wait_time_days,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_reminder(address: &str, grantee_name: &str, atype: &str, days_left: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_reminder",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "grantee_name": grantee_name,
            "atype": atype,
            "days_left": days_left,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_rejected(address: &str, grantor_name: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_rejected",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "grantor_name": grantor_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_emergency_access_recovery_timed_out(address: &str, grantee_name: &str, atype: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/emergency_access_recovery_timed_out",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "grantee_name": grantee_name,
            "atype": atype,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_invite_accepted(new_user_email: &str, address: &str, org_name: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/invite_accepted",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "email": new_user_email,
            "org_name": org_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_invite_confirmed(address: &str, org_name: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/invite_confirmed",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "org_name": org_name,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_new_device_logged_in(address: &str, ip: IpAddr, dt: DateTime<Utc>, device: &Device) -> Result<()> {
    use crate::util::upcase_first;

    let fmt = "%A, %B %_d, %Y at %r %Z";
    let (subject, body_html, body_text) = get_text(
        "email/new_device_logged_in",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "ip": ip,
            "device_name": upcase_first(&device.name),
            "device_type": device_type_name(device.atype),
            "datetime": crate::util::format_naive_datetime_local(dt, fmt),
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_incomplete_2fa_login(address: &str, ip: &str, dt: DateTime<Utc>, device_name: &str, device_type: i32) -> Result<()> {
    use crate::util::upcase_first;

    let fmt = "%A, %B %_d, %Y at %r %Z";
    let (subject, body_html, body_text) = get_text(
        "email/incomplete_2fa_login",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "ip": ip,
            "device_name": upcase_first(device_name),
            "device_type": device_type_name(device_type),
            "datetime": crate::util::format_naive_datetime_local(dt, fmt),
            "time_limit": CONFIG.settings.incomplete_2fa_time_limit,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_token(address: &str, token: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/twofactor_email",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "token": token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_change_email(address: &str, token: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/change_email",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "token": token,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_set_password(address: &str, user_name: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/set_password",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "user_name": user_name,
        }),
    )?;
    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_test(address: &str) -> Result<()> {
    let (subject, body_html, body_text) = get_text(
        "email/smtp_test",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
        }),
    )?;

    send_email(address, &subject, body_html, body_text).await
}

pub async fn send_admin_reset_password(address: &str, user_name: &str, org_name: &str, reset_master_password: bool, reset_two_factor: bool) -> Result<()> {
    let subject = match (reset_master_password, reset_two_factor) {
        (true, true) => "Master Password Has Been Changed and Two-Step Login Has Been Turned Off",
        (false, true) => "Two-Step Login Has Been Turned Off",
        _ => "Master Password Has Been Changed",
    };
    let (subject, body_html, body_text) = get_text(
        "email/admin_reset_password",
        json!({
            "url": &*PUBLIC_NO_TRAILING_SLASH,
            "img_src": &*SMTP_IMAGE_SRC,
            "user_name": user_name,
            "org_name": org_name,
            "subject": subject,
            "reset_master_password": reset_master_password,
            "reset_two_factor": reset_two_factor,
        }),
    )?;
    send_email(address, &subject, body_html, body_text).await
}

async fn send_with_selected_transport(email: Message) -> Result<()> {
    match SMTP_TRANSPORT.as_ref().unwrap().send(email).await {
        Ok(_) => Ok(()),
        // Match some common errors and make them more user friendly
        Err(e) => {
            if e.is_client() {
                debug!("SMTP client error: {:#?}", e);
                err!(format!("SMTP client error: {e}"));
            } else if e.is_transient() {
                debug!("SMTP 4xx error: {:#?}", e);
                err!(format!("SMTP 4xx error: {e}"));
            } else if e.is_permanent() {
                debug!("SMTP 5xx error: {:#?}", e);
                let mut msg = e.to_string();
                // Add a special check for 535 to add a more descriptive message
                if msg.contains("(535)") {
                    msg = format!("{msg} - Authentication credentials invalid");
                }
                err!(format!("SMTP 5xx error: {msg}"));
            } else if e.is_timeout() {
                debug!("SMTP timeout error: {:#?}", e);
                err!(format!("SMTP timeout error: {e}"));
            } else if e.is_tls() {
                debug!("SMTP encryption error: {:#?}", e);
                err!(format!("SMTP encryption error: {e}"));
            } else {
                debug!("SMTP error: {:#?}", e);
                err!(format!("SMTP error: {e}"));
            }
        }
    }
}

async fn send_email(address: &str, subject: &str, body_html: String, body_text: String) -> Result<()> {
    let Some(smtp) = &CONFIG.smtp else {
        return Ok(());
    };

    let body = if smtp.embed_images {
        let logo_gray_body = Body::new(include_bytes!("./static/images/logo-gray.png").to_vec());
        let mail_github_body = Body::new(include_bytes!("./static/images/mail-github.png").to_vec());
        MultiPart::alternative().singlepart(SinglePart::plain(body_text)).multipart(
            MultiPart::related()
                .singlepart(SinglePart::html(body_html))
                .singlepart(Attachment::new_inline(String::from("logo-gray.png")).body(logo_gray_body, "image/png".parse().unwrap()))
                .singlepart(Attachment::new_inline(String::from("mail-github.png")).body(mail_github_body, "image/png".parse().unwrap())),
        )
    } else {
        MultiPart::alternative_plain_html(body_text, body_html)
    };

    let email = Message::builder()
        .message_id(Some(format!("<{}@{}>", uuid::Uuid::new_v4(), smtp.from_address.split('@').collect::<Vec<&str>>()[1])))
        .to(Mailbox::new(None, Address::from_str(address).map_err(Error::internal)?))
        .from(Mailbox::new(Some(smtp.from_name.clone()), Address::from_str(&smtp.from_address).map_err(Error::internal)?))
        .subject(subject)
        .multipart(body)
        .map_err(Error::internal)?;

    send_with_selected_transport(email).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_harness::init_globals;

    /// Mail is disabled in the test config, so `send_email` is a no-op — but the
    /// templates are still rendered, and handlebars runs in strict mode. These
    /// catch senders whose variables drift out of sync with their template.
    #[tokio::test]
    async fn new_device_logged_in_renders() {
        init_globals().await;
        let device = Device::new(Uuid::new_v4(), Uuid::new_v4(), "firefox".to_string(), 10);
        let (subject, body_html, body_text) =
            get_text("email/new_device_logged_in", json!({ "url": &*PUBLIC_NO_TRAILING_SLASH, "img_src": &*SMTP_IMAGE_SRC, "ip": "127.0.0.1", "device_name": "Firefox", "device_type": device_type_name(device.atype), "datetime": "now" })).unwrap();
        assert!(subject.contains("Firefox"));
        assert!(body_html.contains("Firefox"));
        assert!(body_text.contains("Firefox"));
        send_new_device_logged_in("user@example.com", IpAddr::from([127, 0, 0, 1]), Utc::now(), &device).await.unwrap();
    }

    #[tokio::test]
    async fn incomplete_2fa_login_renders() {
        init_globals().await;
        send_incomplete_2fa_login("user@example.com", "127.0.0.1", Utc::now(), "firefox", 10).await.unwrap();
    }

    #[tokio::test]
    async fn invite_link_carries_everything_the_web_vault_needs() {
        crate::test_harness::init_globals().await;
        let user = User::new("a+b@test.example".to_string());
        let org_id = Uuid::new_v4();
        let link = org_invite_url(&user, Some(org_id), "R&D #1", "to.k-en");

        let (page, query) = link.split_once('?').unwrap();
        assert_eq!(page, format!("{}/#/accept-organization/", *PUBLIC_NO_TRAILING_SLASH));
        let params: std::collections::HashMap<_, _> = url::form_urlencoded::parse(query.as_bytes()).into_owned().collect();
        for (name, value) in [
            ("email", "a+b@test.example"),
            ("organizationName", "R&D #1"),
            ("organizationId", &org_id.to_string()),
            ("organizationUserId", &user.uuid.to_string()),
            ("token", "to.k-en"),
            ("initOrganization", "false"),
            ("orgUserHasExistingUser", "false"),
        ] {
            assert_eq!(params.get(name).map(String::as_str), Some(value), "{name}");
        }
    }
}
