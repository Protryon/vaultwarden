use std::{io::ErrorKind, path::PathBuf};

use axol::{ErrorExt, Result};
use log::{debug, error};
use serde_json::{Value, json};
use tokio_postgres::Row;
use url::Url;
use uuid::Uuid;

use crate::{
    CONFIG,
    auth::{encode_jwt, generate_file_download_claims},
    db::Conn,
};

use super::Cipher;

/// Folders with the uploads of what was just deleted from the database. They can't be brought back,
/// so [`remove`](Self::remove) them only once the transaction is committed.
#[derive(Default)]
#[must_use = "the files stay on disk until `remove` is called"]
pub struct DeletedFiles(Vec<PathBuf>);

impl DeletedFiles {
    pub fn of_ciphers(cipher_uuids: impl IntoIterator<Item = Uuid>) -> Self {
        Self(cipher_uuids.into_iter().map(|uuid| CONFIG.folders.attachments().join(uuid.to_string())).collect())
    }

    pub fn of_sends(send_uuids: impl IntoIterator<Item = Uuid>) -> Self {
        Self(send_uuids.into_iter().map(|uuid| CONFIG.folders.sends().join(uuid.to_string())).collect())
    }

    pub fn and(mut self, other: Self) -> Self {
        self.0.extend(other.0);
        self
    }

    /// The rows are gone already, so a failure is only logged.
    pub async fn remove(self) {
        for folder in self.0 {
            match tokio::fs::remove_dir_all(&folder).await {
                Err(e) if e.kind() != ErrorKind::NotFound => error!("failed to remove {}: {e}", folder.display()),
                _ => {}
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct Attachment {
    pub uuid: Uuid,
    pub cipher_uuid: Uuid,
    pub file_name: String,
    pub file_size: i32,
    pub akey: Option<String>,
}

impl From<Row> for Attachment {
    fn from(row: Row) -> Self {
        Self {
            uuid: row.get(0),
            cipher_uuid: row.get(1),
            file_name: row.get(2),
            file_size: row.get(3),
            akey: row.get(4),
        }
    }
}

impl Attachment {
    pub const fn new(uuid: Uuid, cipher_uuid: Uuid, file_name: String, file_size: i32, akey: Option<String>) -> Self {
        Self {
            uuid,
            cipher_uuid,
            file_name,
            file_size,
            akey,
        }
    }

    pub fn get_file_path(&self) -> PathBuf {
        CONFIG.folders.attachments().join(self.cipher_uuid.to_string()).join(self.uuid.to_string())
    }

    /// Whoever has the link can download the (encrypted) file, so it only works for a few minutes.
    pub fn get_url(&self) -> Url {
        let mut url = CONFIG.settings.public.clone();
        url.path_segments_mut().unwrap().push("attachments");
        url.path_segments_mut().unwrap().push(&self.cipher_uuid.to_string());
        url.path_segments_mut().unwrap().push(&self.uuid.to_string());
        let token = encode_jwt(&generate_file_download_claims(self.cipher_uuid, self.uuid));
        url.query_pairs_mut().append_pair("token", &token);
        url
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.uuid,
            "url": self.get_url(),
            "fileName": self.file_name,
            "size": self.file_size.to_string(),
            "sizeName": crate::util::get_display_size(self.file_size.into()),
            "key": self.akey,
            "object": "attachment"
        })
    }
}

/// Database methods
impl Attachment {
    pub async fn save(&self, conn: &Conn) -> Result<()> {
        conn.execute(
            r"INSERT INTO attachments (uuid, cipher_uuid, file_name, file_size, akey) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (uuid) DO UPDATE
        SET
        cipher_uuid = EXCLUDED.cipher_uuid,
        file_name = EXCLUDED.file_name,
        file_size = EXCLUDED.file_size,
        akey = EXCLUDED.akey",
            &[&self.uuid, &self.cipher_uuid, &self.file_name, &self.file_size, &self.akey],
        )
        .await
        .ise()?;
        Cipher::flag_revision(conn, self.cipher_uuid).await.ise()?;
        Ok(())
    }

    /// Only the row: call [`delete_file`](Self::delete_file) once the transaction is committed.
    pub async fn delete(&self, conn: &Conn) -> Result<()> {
        conn.execute(r"DELETE FROM attachments WHERE uuid = $1", &[&self.uuid]).await.ise()?;
        Cipher::flag_revision(conn, self.cipher_uuid).await.ise()?;
        Ok(())
    }

    pub async fn delete_file(&self) -> Result<()> {
        let file_path = self.get_file_path();
        match crate::util::delete_file(&file_path).await {
            // Ignore "file not found" errors. This can happen when the
            // upstream caller has already cleaned up the file as part of
            // its own error handling.
            Err(e) if e.kind() == ErrorKind::NotFound => {
                debug!("File '{}' already deleted.", file_path.display());
                Ok(())
            }
            Err(e) => Err(e.into()),
            _ => Ok(()),
        }
    }

    pub async fn get(conn: &Conn, uuid: Uuid) -> Result<Option<Self>> {
        Ok(conn.query_opt(r"SELECT * FROM attachments WHERE uuid = $1", &[&uuid]).await.ise()?.map(Into::into))
    }

    pub async fn get_with_cipher(conn: &Conn, uuid: Uuid, cipher_uuid: Uuid) -> Result<Option<Self>> {
        Ok(conn.query_opt(r"SELECT * FROM attachments WHERE uuid = $1 AND cipher_uuid = $2", &[&uuid, &cipher_uuid]).await.ise()?.map(Into::into))
    }

    pub async fn get_with_cipher_and_user(conn: &Conn, uuid: Uuid, cipher_uuid: Uuid, user_uuid: Uuid) -> Result<Option<Self>> {
        Ok(conn
            .query_opt(
                r"
            SELECT a.* FROM attachments a
            INNER JOIN user_cipher_auth uca ON uca.cipher_uuid = a.cipher_uuid AND uca.user_uuid = $3
            WHERE a.uuid = $1 AND a.cipher_uuid = $2",
                &[&uuid, &cipher_uuid, &user_uuid],
            )
            .await
            .ise()?
            .map(Into::into))
    }

    pub async fn get_with_cipher_and_user_writable(conn: &Conn, uuid: Uuid, cipher_uuid: Uuid, user_uuid: Uuid) -> Result<Option<Self>> {
        Ok(conn
            .query_opt(
                r"
            SELECT a.* FROM attachments a
            INNER JOIN user_cipher_auth uca ON uca.cipher_uuid = a.cipher_uuid AND uca.user_uuid = $3 AND NOT uca.read_only
            WHERE a.uuid = $1 AND a.cipher_uuid = $2",
                &[&uuid, &cipher_uuid, &user_uuid],
            )
            .await
            .ise()?
            .map(Into::into))
    }

    pub async fn find_by_ciphers(conn: &Conn, cipher_uuids: &[Uuid]) -> Result<Vec<Self>> {
        if cipher_uuids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = r"SELECT * FROM attachments WHERE cipher_uuid = ANY($1)";
        Ok(conn.query(sql, &[&cipher_uuids]).await.ise()?.into_iter().map(|x| x.into()).collect())
    }

    pub async fn find_by_cipher(conn: &Conn, cipher_uuid: Uuid) -> Result<Vec<Self>> {
        Ok(conn.query(r"SELECT * FROM attachments WHERE cipher_uuid = $1", &[&cipher_uuid]).await.ise()?.into_iter().map(|x| x.into()).collect())
    }

    pub async fn size_count_by_user(conn: &Conn, user_uuid: Uuid) -> Result<(i64, i64)> {
        let row = conn
            .query_one(
                r"
            SELECT coalesce(sum(a.file_size), 0)::INT8, coalesce(count(a.uuid), 0)
            FROM attachments a
            INNER JOIN ciphers c ON c.uuid = a.cipher_uuid
            WHERE c.user_uuid = $1
        ",
                &[&user_uuid],
            )
            .await
            .ise()?;
        Ok((row.get(0), row.get(1)))
    }

    pub async fn size_count_by_organization(conn: &Conn, organization_uuid: Uuid) -> Result<(i64, i64)> {
        let row = conn
            .query_one(
                r"
            SELECT coalesce(sum(a.file_size), 0)::INT8, coalesce(count(a.uuid), 0)
            FROM attachments a
            INNER JOIN ciphers c ON c.uuid = a.cipher_uuid
            WHERE c.organization_uuid = $1
        ",
                &[&organization_uuid],
            )
            .await
            .ise()?;
        Ok((row.get(0), row.get(1)))
    }
}
