use axol::{ConnectInfo, MatchedPath, prelude::*};
use chrono::{Duration, Utc};
use log::{error, warn};
use once_cell::sync::Lazy;
use std::collections::HashMap;

use jsonwebtoken::{self, Algorithm, DecodingKey, EncodingKey, Header, errors::ErrorKind};
use serde::Deserialize;
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::CONFIG;
use crate::db::{Conn, DB, Device, User, UserOrgStatus, UserOrgType, UserOrganization, UserStampException};

const JWT_ALGORITHM: Algorithm = Algorithm::RS256;

pub static DEFAULT_VALIDITY: Lazy<Duration> = Lazy::new(|| Duration::hours(2));
static JWT_HEADER: Lazy<Header> = Lazy::new(|| Header::new(JWT_ALGORITHM));

pub static JWT_LOGIN_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|login", CONFIG.settings.public));
static JWT_INVITE_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|invite", CONFIG.settings.public));
static JWT_EMERGENCY_ACCESS_INVITE_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|emergencyaccessinvite", CONFIG.settings.public));
static JWT_SSOTOKEN_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|ssotoken", CONFIG.settings.public));
static JWT_DELETE_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|delete", CONFIG.settings.public));
static JWT_VERIFYEMAIL_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|verifyemail", CONFIG.settings.public));
static JWT_ADMIN_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|admin", CONFIG.settings.public));
static JWT_SEND_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|send", CONFIG.settings.public));
static JWT_ORG_API_KEY_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|api.organization", CONFIG.settings.public));
static JWT_REGISTER_VERIFY_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|registerverify", CONFIG.settings.public));
static JWT_2FA_USER_VERIFICATION_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|2fauserverification", CONFIG.settings.public));

static JWT_FILE_DOWNLOAD_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|file_download", CONFIG.settings.public));
static JWT_2FA_REMEMBER_ISSUER: Lazy<String> = Lazy::new(|| format!("{}|2faremember", CONFIG.settings.public));

static PRIVATE_RSA_KEY: Lazy<EncodingKey> = Lazy::new(|| {
    let key = std::fs::read(CONFIG.private_rsa_key()).unwrap_or_else(|e| panic!("Error loading private RSA Key. \n{e}"));
    EncodingKey::from_rsa_pem(&key).unwrap_or_else(|e| panic!("Error decoding private RSA Key.\n{e}"))
});
static PUBLIC_RSA_KEY: Lazy<DecodingKey> = Lazy::new(|| {
    let key = std::fs::read(CONFIG.public_rsa_key()).unwrap_or_else(|e| panic!("Error loading public RSA Key. \n{e}"));
    DecodingKey::from_rsa_pem(&key).unwrap_or_else(|e| panic!("Error decoding public RSA Key.\n{e}"))
});

pub fn load_keys() {
    Lazy::force(&PRIVATE_RSA_KEY);
    Lazy::force(&PUBLIC_RSA_KEY);
}

pub fn encode_jwt<T: Serialize>(claims: &T) -> String {
    match jsonwebtoken::encode(&JWT_HEADER, claims, &PRIVATE_RSA_KEY) {
        Ok(token) => token,
        Err(e) => panic!("Error encoding jwt {e}"),
    }
}

fn decode_jwt<T: DeserializeOwned>(token: &str, issuer: String) -> Result<T> {
    let mut validation = jsonwebtoken::Validation::new(JWT_ALGORITHM);
    validation.leeway = 30; // 30 seconds
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.set_issuer(&[issuer]);

    let token = token.replace(char::is_whitespace, "");
    match jsonwebtoken::decode(&token, &PUBLIC_RSA_KEY, &validation) {
        Ok(d) => Ok(d.claims),
        Err(err) => match *err.kind() {
            ErrorKind::InvalidToken => err!("Token is invalid"),
            ErrorKind::InvalidIssuer => err!("Issuer is invalid"),
            ErrorKind::ExpiredSignature => err!("Token has expired"),
            _ => err!("Error decoding JWT"),
        },
    }
}

pub fn decode_login(token: &str) -> Result<LoginJwtClaims> {
    decode_jwt(token, JWT_LOGIN_ISSUER.to_string())
}

pub fn decode_invite(token: &str) -> Result<InviteJwtClaims> {
    decode_jwt(token, JWT_INVITE_ISSUER.to_string())
}

pub fn decode_emergency_access_invite(token: &str) -> Result<EmergencyAccessInviteJwtClaims> {
    decode_jwt(token, JWT_EMERGENCY_ACCESS_INVITE_ISSUER.to_string())
}

pub fn decode_delete(token: &str) -> Result<BasicJwtClaims> {
    decode_jwt(token, JWT_DELETE_ISSUER.to_string())
}

pub fn decode_verify_email(token: &str) -> Result<BasicJwtClaims> {
    decode_jwt(token, JWT_VERIFYEMAIL_ISSUER.to_string())
}

pub fn decode_admin(token: &str) -> Result<BasicJwtClaims> {
    decode_jwt(token, JWT_ADMIN_ISSUER.to_string())
}

pub fn decode_send(token: &str) -> Result<BasicJwtClaims> {
    decode_jwt(token, JWT_SEND_ISSUER.to_string())
}

pub fn decode_api_org(token: &str) -> Result<OrgApiKeyLoginJwtClaims> {
    decode_jwt(token, JWT_ORG_API_KEY_ISSUER.to_string())
}

pub fn decode_register_verify(token: &str) -> Result<RegisterVerifyJwtClaims> {
    decode_jwt(token, JWT_REGISTER_VERIFY_ISSUER.to_string())
}

pub fn decode_2fa_user_verification(token: &str) -> Result<TwoFactorUserVerificationJwtClaims> {
    decode_jwt(token, JWT_2FA_USER_VERIFICATION_ISSUER.to_string())
}

pub fn decode_file_download(token: &str) -> Result<BasicJwtClaims> {
    decode_jwt(token, JWT_FILE_DOWNLOAD_ISSUER.to_string())
}

pub fn decode_2fa_remember(token: &str) -> Result<TwoFactorRememberJwtClaims> {
    decode_jwt(token, JWT_2FA_REMEMBER_ISSUER.to_string())
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LoginJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: Uuid,

    pub premium: bool,
    pub name: String,
    pub email: String,
    pub email_verified: bool,

    pub orgowner: Vec<Uuid>,
    pub orgadmin: Vec<Uuid>,
    pub orguser: Vec<Uuid>,
    pub orgmanager: Vec<Uuid>,

    // user security_stamp
    pub sstamp: Uuid,
    // device uuid
    pub device: Uuid,
    // [ "api", "offline_access" ]
    pub scope: Vec<String>,
    // [ "Application" ]
    pub amr: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InviteJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject (and user_uuid)
    pub sub: Uuid,

    pub email: String,
    pub org_uuid: Option<Uuid>,
    pub invited_by_email: Option<String>,
}

pub fn generate_invite_claims(user_uuid: Uuid, email: String, org_uuid: Option<Uuid>, invited_by_email: Option<String>) -> InviteJwtClaims {
    let time_now = Utc::now();
    let expire_hours = i64::from(CONFIG.settings.invitation_expiration_hours);
    InviteJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::hours(expire_hours)).timestamp(),
        iss: JWT_INVITE_ISSUER.to_string(),
        sub: user_uuid,
        email,
        org_uuid,
        invited_by_email,
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterVerifyJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject (the email being verified)
    pub sub: String,

    pub name: Option<String>,
    // Whether the email was actually verified (i.e. the token was delivered by email
    // rather than handed straight to the client because mail is disabled).
    pub verified: bool,
}

pub fn generate_register_verify_claims(email: String, name: Option<String>, verified: bool) -> RegisterVerifyJwtClaims {
    let time_now = Utc::now();
    RegisterVerifyJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::minutes(30)).timestamp(),
        iss: JWT_REGISTER_VERIFY_ISSUER.to_string(),
        sub: email,
        name,
        verified,
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EmergencyAccessInviteJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: String,

    pub email: String,
    pub emer_id: Uuid,
    pub grantor_name: String,
    pub grantor_email: String,
}

pub fn generate_emergency_access_invite_claims(
    uuid: String,
    email: String,
    emer_id: Uuid,
    grantor_name: String,
    grantor_email: String,
) -> EmergencyAccessInviteJwtClaims {
    let time_now = Utc::now();
    let expire_hours = i64::from(CONFIG.settings.invitation_expiration_hours);
    EmergencyAccessInviteJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::hours(expire_hours)).timestamp(),
        iss: JWT_EMERGENCY_ACCESS_INVITE_ISSUER.to_string(),
        sub: uuid,
        email,
        emer_id,
        grantor_name,
        grantor_email,
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OrgApiKeyLoginJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: Uuid,

    pub client_id: String,
    pub client_sub: Uuid,
    pub scope: Vec<String>,
}

pub fn generate_organization_api_key_login_claims(uuid: Uuid, org_id: Uuid) -> OrgApiKeyLoginJwtClaims {
    let time_now = Utc::now();
    OrgApiKeyLoginJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::hours(1)).timestamp(),
        iss: JWT_ORG_API_KEY_ISSUER.to_string(),
        sub: uuid,
        client_id: format!("organization.{org_id}"),
        client_sub: org_id,
        scope: vec!["api.organization".into()],
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BasicJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: String,
}

pub fn generate_delete_claims(uuid: String) -> BasicJwtClaims {
    let time_now = Utc::now();
    let expire_hours = i64::from(CONFIG.settings.invitation_expiration_hours);
    BasicJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::hours(expire_hours)).timestamp(),
        iss: JWT_DELETE_ISSUER.to_string(),
        sub: uuid,
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SsoTokenJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject
    pub sub: Uuid,
    pub domainhint: String,
}

pub fn generate_ssotoken_claims(org_id: Uuid, domainhint: String) -> SsoTokenJwtClaims {
    let time_now = Utc::now();
    SsoTokenJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::minutes(2)).timestamp(),
        iss: JWT_SSOTOKEN_ISSUER.to_string(),
        sub: org_id,
        domainhint,
    }
}

pub fn generate_verify_email_claims(uuid: String) -> BasicJwtClaims {
    let time_now = Utc::now();
    let expire_hours = i64::from(CONFIG.settings.invitation_expiration_hours);
    BasicJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::hours(expire_hours)).timestamp(),
        iss: JWT_VERIFYEMAIL_ISSUER.to_string(),
        sub: uuid,
    }
}

pub fn generate_admin_claims() -> BasicJwtClaims {
    let time_now = Utc::now();
    BasicJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::minutes(CONFIG.advanced.admin_session_lifetime)).timestamp(),
        iss: JWT_ADMIN_ISSUER.to_string(),
        sub: "admin_panel".to_string(),
    }
}

pub fn generate_send_claims(send_id: Uuid, file_id: Uuid) -> BasicJwtClaims {
    let time_now = Utc::now();
    BasicJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::minutes(2)).timestamp(),
        iss: JWT_SEND_ISSUER.to_string(),
        sub: format!("{send_id}/{file_id}"),
    }
}

/// Opens one attachment, see `Attachment::get_url`.
pub fn generate_file_download_claims(cipher_id: Uuid, attachment_id: Uuid) -> BasicJwtClaims {
    let time_now = Utc::now();
    BasicJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::minutes(5)).timestamp(),
        iss: JWT_FILE_DOWNLOAD_ISSUER.to_string(),
        sub: format!("{cipher_id}/{attachment_id}"),
    }
}

/// Opens the Send itself. The subject has no file id, so it can't pass for a download token.
pub fn generate_send_access_claims(send_id: Uuid) -> BasicJwtClaims {
    let time_now = Utc::now();
    BasicJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::minutes(2)).timestamp(),
        iss: JWT_SEND_ISSUER.to_string(),
        sub: send_id.to_string(),
    }
}

/// The Send a visitor was granted access to by the `send_access` grant.
pub struct SendAccessHeaders {
    pub send_uuid: Uuid,
}

#[async_trait::async_trait]
impl<'a> FromRequestParts<'a> for SendAccessHeaders {
    async fn from_request_parts(req: RequestPartsRef<'a>) -> Result<Self> {
        let token = req.headers.get("authorization").and_then(|x| x.strip_prefix("Bearer ")).ok_or(Error::unauthorized("missing authorization header"))?;
        let claims = decode_send(token).map_err(|_| Error::unauthorized("invalid token"))?;
        let send_uuid = claims.sub.parse().map_err(|_| Error::unauthorized("invalid token"))?;
        Ok(Self {
            send_uuid,
        })
    }
}

/// Short-lived token minted by the 2FA setup GET endpoints (`get-authenticator`, `get-duo`, …)
/// once the user proves knowledge of their master password, and replayed on the matching
/// enable/disable request. Mirrors Bitwarden's `userVerificationToken`, which the modern
/// web-vault uses in place of re-sending the master-password hash. Bound to a single user and
/// 2FA provider so a token minted for one provider can't authorize changes to another.
#[derive(Debug, Serialize, Deserialize)]
pub struct TwoFactorUserVerificationJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject (user uuid)
    pub sub: Uuid,
    // The 2FA provider type this token authorizes (TwoFactorType repr).
    pub provider: i32,
}

pub fn generate_2fa_user_verification_claims(user_uuid: Uuid, provider: i32) -> TwoFactorUserVerificationJwtClaims {
    let time_now = Utc::now();
    TwoFactorUserVerificationJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::minutes(15)).timestamp(),
        iss: JWT_2FA_USER_VERIFICATION_ISSUER.to_string(),
        sub: user_uuid,
        provider,
    }
}

/// Lets a device skip the second factor for a while, see `Device::refresh_twofactor_remember`.
#[derive(Debug, Serialize, Deserialize)]
pub struct TwoFactorRememberJwtClaims {
    // Not before
    pub nbf: i64,
    // Expiration time
    pub exp: i64,
    // Issuer
    pub iss: String,
    // Subject (device uuid)
    pub sub: Uuid,
    pub user_uuid: Uuid,
    // Makes every token a different one
    pub jti: Uuid,
}

pub fn generate_2fa_remember_claims(device_uuid: Uuid, user_uuid: Uuid) -> TwoFactorRememberJwtClaims {
    let time_now = Utc::now();
    TwoFactorRememberJwtClaims {
        nbf: time_now.timestamp(),
        exp: (time_now + Duration::days(30)).timestamp(),
        iss: JWT_2FA_REMEMBER_ISSUER.to_string(),
        sub: device_uuid,
        user_uuid,
        jti: Uuid::new_v4(),
    }
}

//
// Bearer token authentication
//

pub struct ClientHeaders {
    pub device_type: i32,
    pub ip: ClientIp,
}

#[async_trait::async_trait]
impl<'a> FromRequestParts<'a> for ClientHeaders {
    async fn from_request_parts(req: RequestPartsRef<'a>) -> Result<Self> {
        let ip = ClientIp::from_request_parts(req).await?;
        // When unknown or unable to parse, return 14, which is 'Unknown Browser'
        let device_type: i32 = req.headers.get("device-type").map(|d| d.parse().unwrap_or(14)).unwrap_or_else(|| 14);

        Ok(ClientHeaders {
            device_type,
            ip,
        })
    }
}

pub struct Headers {
    pub device: Device,
    pub user: User,
    pub ip: IpAddr,
}

#[async_trait::async_trait]
impl<'a> FromRequestParts<'a> for Headers {
    async fn from_request_parts(req: RequestPartsRef<'a>) -> Result<Self> {
        let ip = ClientIp::from_request_parts(req).await?.ip;

        let access_token =
            req.headers.get("authorization").and_then(|x| x.strip_prefix("Bearer ")).ok_or(Error::unauthorized("missing authorization header"))?;

        // Check JWT token is valid and get device and user from it
        let claims = match decode_login(access_token) {
            Ok(claims) => claims,
            Err(_) => return Err(Error::unauthorized("invalid token")),
        };

        let device_uuid = claims.device;
        let user_uuid = claims.sub;

        let conn = DB.get().await.ise()?;

        let device = match Device::find_by_uuid_and_user(&conn, device_uuid, user_uuid).await? {
            Some(device) => device,
            None => return Err(Error::unauthorized("device not found")),
        };

        let user = match User::get(&conn, user_uuid).await? {
            Some(user) => user,
            None => return Err(Error::unauthorized("user not found")),
        };

        if !user.enabled {
            return Err(Error::unauthorized("user is disabled"));
        }

        if user.security_stamp != claims.sstamp {
            if let Some(stamp_exception) = user.stamp_exception.as_deref().and_then(|s| serde_json::from_str::<UserStampException>(s).ok()) {
                let matched_path = MatchedPath::from_request_parts(req).await?;

                // Check if the stamp exception has expired first.
                // Then, check if the current route matches any of the allowed routes.
                // After that check the stamp in exception matches the one in the claims.
                if Utc::now().timestamp() > stamp_exception.expire {
                    // If the stamp exception has been expired remove it from the database.
                    // This prevents checking this stamp exception for new requests.
                    let mut user = user;
                    user.reset_stamp_exception();
                    if let Err(e) = user.save(&conn).await {
                        error!("Error updating user: {:#?}", e);
                    }
                    return Err(Error::unauthorized("Stamp exception is expired"));
                } else if !stamp_exception.routes.iter().any(|x| x == &*matched_path.0) {
                    return Err(Error::unauthorized("Invalid security stamp: Current route and exception route do not match"));
                } else if stamp_exception.security_stamp != claims.sstamp {
                    return Err(Error::unauthorized("Invalid security stamp for matched stamp exception"));
                }
            } else {
                return Err(Error::unauthorized("Invalid security stamp"));
            }
        }

        Ok(Headers {
            device,
            user,
            ip,
        })
    }
}

pub struct OrgHeaders {
    pub device: Device,
    pub user: User,
    pub org_user_type: UserOrgType,
    pub org_user: UserOrganization,
    /// The organization the membership/role check was performed against. Handlers that also
    /// take the org id from their own `Path` must verify it matches this (see
    /// `api::core::organizations::check_org_id`).
    pub org_id: Uuid,
    pub ip: IpAddr,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgIdQuery {
    organization_id: Uuid,
}

#[async_trait::async_trait]
impl<'a> FromRequestParts<'a> for OrgHeaders {
    async fn from_request_parts(req: RequestPartsRef<'a>) -> Result<Self> {
        let headers = Headers::from_request_parts(req).await?;

        // org_id is usually a path param ("/organizations/:org_uuid"), but a few routes
        // (e.g. "/ciphers/import-organization") only carry it as the `organizationId` query value.
        //
        // The path is authoritative: whenever the route has an `org_uuid` segment the query is
        // ignored entirely, so `?organizationId=` can never redirect the role check to a
        // different org than the one the handler acts on (CVE-2025-24365, dani 952992c).
        let path_params = Path::<HashMap<String, String>>::from_request_parts(req).await.map(|p| p.0).unwrap_or_default();
        let url_org_id: Option<Uuid> = if let Some(raw) = path_params.get("org_uuid") {
            match Uuid::parse_str(raw) {
                Ok(org_id) => Some(org_id),
                Err(_) => return Err(Error::bad_request("Invalid organization id")),
            }
        } else if let Ok(Query(query)) = Query::<OrgIdQuery>::from_request_parts(req).await {
            Some(query.organization_id)
        } else {
            None
        };

        match url_org_id {
            Some(org_id) => {
                let conn = DB.get().await.ise()?;

                let user = headers.user;
                let org_user = match UserOrganization::get(&conn, user.uuid, org_id).await? {
                    Some(user) => {
                        if user.status() == UserOrgStatus::Confirmed {
                            user
                        } else {
                            return Err(Error::forbidden("The current user isn't confirmed member of the organization"));
                        }
                    }
                    None => {
                        return Err(Error::forbidden("The current user isn't member of the organization"));
                    }
                };

                Ok(Self {
                    device: headers.device,
                    user,
                    org_user_type: org_user.atype,
                    org_user,
                    org_id,
                    ip: headers.ip,
                })
            }
            _ => Err(Error::internal(anyhow::anyhow!("Error getting the organization id"))),
        }
    }
}

pub struct OrgAdminHeaders {
    pub device: Device,
    pub user: User,
    pub org_user_type: UserOrgType,
    pub client_version: Option<String>,
    pub ip: IpAddr,
    pub org_id: Uuid,
}

#[async_trait::async_trait]
impl<'a> FromRequestParts<'a> for OrgAdminHeaders {
    async fn from_request_parts(req: RequestPartsRef<'a>) -> Result<Self> {
        let headers = OrgHeaders::from_request_parts(req).await?;
        let client_version = req.headers.get("bitwarden-client-version").map(|x| x.to_string());
        if headers.org_user_type < UserOrgType::Admin {
            err!("You need to be Admin or Owner to call this endpoint");
        }
        Ok(Self {
            device: headers.device,
            user: headers.user,
            org_user_type: headers.org_user_type,
            client_version,
            ip: headers.ip,
            org_id: headers.org_id,
        })
    }
}

impl From<OrgAdminHeaders> for Headers {
    fn from(h: OrgAdminHeaders) -> Headers {
        Headers {
            device: h.device,
            user: h.user,
            ip: h.ip,
        }
    }
}

#[derive(Deserialize)]
struct ColIdPath {
    col_id: Uuid,
}

#[derive(Deserialize)]
struct ColIdQuery {
    #[serde(rename = "collectionId")]
    collection_id: Uuid,
}

// col_id is usually the fourth path param ("/organizations/<org_id>/collections/<col_id>"),
// but there could be cases where it is a query value.
// First check the path, if this is not a valid uuid, try the query values.
async fn get_col_id(req: RequestPartsRef<'_>) -> Option<Uuid> {
    if let Ok(Path(col_id)) = Path::<ColIdPath>::from_request_parts(req).await {
        return Some(col_id.col_id);
    }

    if let Ok(col_id) = Query::<ColIdQuery>::from_request_parts(req).await {
        return Some(col_id.collection_id);
    }

    None
}

/// The ManagerHeaders are used to check if you are at least a Manager
/// and can manage the specific collection provided via the <col_id>/collections/collectionId.
/// This does strict checking on the collection_id, ManagerHeadersLoose does not.
pub struct ManagerHeaders {
    pub device: Device,
    pub user: User,
    // The extractor has already enforced the minimum type; handlers that need finer checks use
    // OrgHeaders directly.
    #[allow(dead_code)]
    pub org_user_type: UserOrgType,
    pub ip: IpAddr,
    pub org_id: Uuid,
}

#[async_trait::async_trait]
impl<'a> FromRequestParts<'a> for ManagerHeaders {
    async fn from_request_parts(req: RequestPartsRef<'a>) -> Result<Self> {
        let headers = OrgHeaders::from_request_parts(req).await?;
        if headers.org_user_type < UserOrgType::Manager {
            err!("You need to be Admin or Owner or Manager with sufficient permissions to call this endpoint")
        }
        let conn = DB.get().await.map_err(Error::internal)?;
        let Some(col_id) = get_col_id(req).await else {
            err!("Error getting the collection id");
        };
        if !headers.org_user.may_manage_collection(&conn, col_id).await? {
            err!("Collection not found");
        }
        Ok(Self {
            device: headers.device,
            user: headers.user,
            org_user_type: headers.org_user_type,
            ip: headers.ip,
            org_id: headers.org_id,
        })
    }
}

impl From<ManagerHeaders> for Headers {
    fn from(h: ManagerHeaders) -> Headers {
        Headers {
            device: h.device,
            user: h.user,
            ip: h.ip,
        }
    }
}

/// The ManagerHeadersLoose is used when you at least need to be a Manager,
/// but there is no collection_id sent with the request (either in the path or as form data).
pub struct ManagerHeadersLoose {
    pub device: Device,
    pub user: User,
    pub org_user: UserOrganization,
    pub org_user_type: UserOrgType,
    pub ip: IpAddr,
    pub org_id: Uuid,
}

#[async_trait::async_trait]
impl<'a> FromRequestParts<'a> for ManagerHeadersLoose {
    async fn from_request_parts(req: RequestPartsRef<'a>) -> Result<Self> {
        let headers = OrgHeaders::from_request_parts(req).await?;
        if headers.org_user_type < UserOrgType::Manager {
            err!("You need to be Admin or Owner or Manager to call this endpoint")
        }
        Ok(Self {
            device: headers.device,
            user: headers.user,
            org_user: headers.org_user,
            org_user_type: headers.org_user_type,
            ip: headers.ip,
            org_id: headers.org_id,
        })
    }
}

impl From<ManagerHeadersLoose> for Headers {
    fn from(h: ManagerHeadersLoose) -> Headers {
        Headers {
            device: h.device,
            user: h.user,
            ip: h.ip,
        }
    }
}

impl ManagerHeaders {
    pub async fn from_loose(h: ManagerHeadersLoose, collections: &[Uuid], conn: &Conn) -> Result<ManagerHeaders> {
        for col_id in collections {
            if !h.org_user.may_manage_collection(conn, *col_id).await? {
                err!("Collection not found");
            }
        }

        Ok(ManagerHeaders {
            device: h.device,
            user: h.user,
            org_user_type: h.org_user_type,
            ip: h.ip,
            org_id: h.org_id,
        })
    }
}

pub struct OrgOwnerHeaders {
    pub device: Device,
    pub user: User,
    pub ip: IpAddr,
    pub org_id: Uuid,
}

#[async_trait::async_trait]
impl<'a> FromRequestParts<'a> for OrgOwnerHeaders {
    async fn from_request_parts(req: RequestPartsRef<'a>) -> Result<Self> {
        let headers = OrgHeaders::from_request_parts(req).await?;
        if headers.org_user_type != UserOrgType::Owner {
            err!("You need to be Owner to call this endpoint")
        }
        Ok(Self {
            device: headers.device,
            user: headers.user,
            ip: headers.ip,
            org_id: headers.org_id,
        })
    }
}

//
// Client IP address detection
//
use std::net::IpAddr;

pub struct ClientIp {
    pub ip: IpAddr,
}

#[async_trait::async_trait]
impl<'a> FromRequestParts<'a> for ClientIp {
    async fn from_request_parts(req: RequestPartsRef<'a>) -> Result<Self> {
        let ip = req.headers.get(&CONFIG.advanced.ip_header).and_then(|ip| {
            match ip.find(',') {
                Some(idx) => &ip[..idx],
                None => ip,
            }
            .parse()
            .map_err(|_| warn!("'{}' header is malformed: {}", CONFIG.advanced.ip_header, ip))
            .ok()
        });

        if let Some(ip) = ip {
            return Ok(ClientIp {
                ip,
            });
        }

        let info = ConnectInfo::from_request_parts(req).await?;

        Ok(ClientIp {
            ip: info.0.ip(),
        })
    }
}
