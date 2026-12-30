use std::collections::HashSet;

use axol::{ErrorExt, Result};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use serde_repr::{Deserialize_repr, Serialize_repr};
use tokio_postgres::Row;
use uuid::Uuid;

use crate::db::Conn;

pub struct TwoFactor {
    pub user_uuid: Uuid,
    pub atype: TwoFactorType,
    pub enabled: bool,
    pub data: Value,
    pub last_used: Option<DateTime<Utc>>,
}

impl From<Row> for TwoFactor {
    fn from(row: Row) -> Self {
        Self {
            user_uuid: row.get(0),
            atype: TwoFactorType::from_repr(row.get(1)).unwrap_or(TwoFactorType::Unknown),
            enabled: row.get(2),
            // `data` is stored as JSON text (the column is TEXT), so parse it back
            // into a Value. Different 2FA types store either a bare string
            // (authenticator secret) or a JSON object (email/yubikey/webauthn/duo).
            data: serde_json::from_str(&row.get::<_, String>(3)).unwrap_or(Value::Null),
            last_used: row.get(4),
        }
    }
}

#[allow(dead_code)]
#[derive(Serialize_repr, Deserialize_repr, strum::FromRepr, Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum TwoFactorType {
    Authenticator = 0,
    Email = 1,
    Duo = 2,
    YubiKey = 3,
    U2f = 4,
    Remember = 5,
    OrganizationDuo = 6,
    Webauthn = 7,
    RecoveryCode = 8,

    // These are implementation details
    U2fRegisterChallenge = 1000,
    U2fLoginChallenge = 1001,
    EmailVerificationChallenge = 1002,
    WebauthnRegisterChallenge = 1003,
    WebauthnLoginChallenge = 1004,

    Unknown = i32::MAX,
}

/// Local methods
impl TwoFactor {
    pub fn new(user_uuid: Uuid, atype: TwoFactorType, data: Value) -> Self {
        Self {
            user_uuid,
            atype,
            enabled: true,
            data,
            last_used: None,
        }
    }

    #[allow(dead_code)]
    pub fn to_json(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "tey": "", // This key and value vary
            "object": "twoFactorAuthenticator" // This value varies
        })
    }

    pub fn to_json_provider(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "type": self.atype as i32,
            "object": "twoFactorProvider"
        })
    }
}

/// Database methods
impl TwoFactor {
    pub async fn save(&self, conn: &Conn) -> Result<()> {
        // The `data` column is TEXT; store the Value as JSON text (see From<Row>).
        let data = serde_json::to_string(&self.data).ise()?;
        conn.execute(
            r"INSERT INTO twofactor (user_uuid, atype, enabled, data, last_used) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (user_uuid, atype) DO UPDATE
        SET
        enabled = EXCLUDED.enabled,
        data = EXCLUDED.data,
        last_used = EXCLUDED.last_used",
            &[&self.user_uuid, &(self.atype as i32), &self.enabled, &data, &self.last_used],
        )
        .await
        .ise()?;
        Ok(())
    }

    pub async fn delete(&self, conn: &Conn) -> Result<()> {
        conn.execute(r"DELETE FROM twofactor WHERE user_uuid = $1 AND atype = $2", &[&self.user_uuid, &(self.atype as i32)]).await.ise()?;
        Ok(())
    }

    pub async fn find_by_user_official(conn: &Conn, user_uuid: Uuid) -> Result<Vec<Self>> {
        // Webauthn (7) without a key is off. Removing the last key used to leave that behind, which locked the user out.
        let sql = r"SELECT * FROM twofactor WHERE user_uuid = $1 AND atype < 1000 AND NOT (atype = 7 AND data = '[]')";
        Ok(conn.query(sql, &[&user_uuid]).await.ise()?.into_iter().map(|x| x.into()).collect())
    }

    /// The members of an organization for whom [`Self::find_by_user_official`] finds something
    pub async fn find_users_by_organization(conn: &Conn, organization_uuid: Uuid) -> Result<HashSet<Uuid>> {
        let sql = r"
            SELECT DISTINCT tf.user_uuid
            FROM twofactor tf
            INNER JOIN user_organizations uo ON uo.user_uuid = tf.user_uuid
            WHERE uo.organization_uuid = $1 AND tf.atype < 1000 AND NOT (tf.atype = 7 AND tf.data = '[]')";
        Ok(conn.query(sql, &[&organization_uuid]).await.ise()?.into_iter().map(|x| x.get(0)).collect())
    }

    pub async fn find_by_user_and_type(conn: &Conn, user_uuid: Uuid, atype: TwoFactorType) -> Result<Option<Self>> {
        Ok(conn.query_opt(r"SELECT * FROM twofactor WHERE user_uuid = $1 AND atype = $2", &[&user_uuid, &(atype as i32)]).await.ise()?.map(Into::into))
    }

    pub async fn delete_all_by_user(conn: &Conn, user_uuid: Uuid) -> Result<()> {
        conn.execute(r"DELETE FROM twofactor WHERE user_uuid = $1", &[&user_uuid]).await.ise()?;
        Ok(())
    }
}
