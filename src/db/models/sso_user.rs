use axol::{ErrorExt, Result};
use tokio_postgres::Row;
use uuid::Uuid;

use crate::db::Conn;

/// Binding between a local account and an SSO identity. `identifier` is
/// `"{issuer}/{subject}"` from a verified id_token (as in dani's `OIDCIdentifier`).
pub struct SsoUser {
    pub user_uuid: Uuid,
    pub identifier: String,
}

impl From<Row> for SsoUser {
    fn from(row: Row) -> Self {
        Self {
            user_uuid: row.get("user_uuid"),
            identifier: row.get("identifier"),
        }
    }
}

impl SsoUser {
    pub async fn save(&self, conn: &Conn) -> Result<()> {
        conn.execute(r"INSERT INTO sso_users (user_uuid, identifier) VALUES ($1, $2)", &[&self.user_uuid, &self.identifier]).await.ise()?;
        Ok(())
    }

    pub async fn find_by_identifier(conn: &Conn, identifier: &str) -> Result<Option<Self>> {
        Ok(conn.query_opt(r"SELECT user_uuid, identifier FROM sso_users WHERE identifier = $1", &[&identifier]).await.ise()?.map(Into::into))
    }

    pub async fn find_by_user(conn: &Conn, user_uuid: Uuid) -> Result<Option<Self>> {
        Ok(conn.query_opt(r"SELECT user_uuid, identifier FROM sso_users WHERE user_uuid = $1", &[&user_uuid]).await.ise()?.map(Into::into))
    }
}
