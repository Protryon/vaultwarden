// TODO: CONFIG.database_init_stmts?

use std::time::Duration;

use always_cell::AlwaysCell;
use bb8::{Pool, PooledConnection};
use bb8_postgres::PostgresConnectionManager;
use log::info;
use tokio_postgres::{Client, Config, NoTls, config::SslMode};

use crate::config::CONFIG;

mod embedded {
    use refinery::embed_migrations;
    embed_migrations!("migrations");
}

mod models;
pub use models::*;

pub type Conn = Client;
pub type ConnOwned = PooledConnection<'static, PostgresConnectionManager<NoTls>>;

pub static DB: AlwaysCell<Pool<PostgresConnectionManager<NoTls>>> = AlwaysCell::new();

pub(super) async fn init() -> anyhow::Result<()> {
    let mut config = Config::new();
    config
        .host(&CONFIG.db.host)
        .port(CONFIG.db.port)
        .user(&CONFIG.db.username)
        .password(&*CONFIG.db.password)
        .dbname(&CONFIG.db.database)
        .connect_timeout(Duration::from_secs(CONFIG.advanced.database_timeout))
        .ssl_mode(SslMode::Disable);
    let _ = config.connect(NoTls).await?;
    let manager = bb8_postgres::PostgresConnectionManager::new(config, NoTls);
    let pool = bb8::Pool::builder()
        .max_size(CONFIG.advanced.database_max_conns)
        .connection_timeout(Duration::from_secs(CONFIG.advanced.database_timeout))
        .build(manager)
        .await?;

    let mut conn = pool.get().await?;
    // `conn` is a pooled connection; deref to the underlying `Client`.
    run_migrations(&mut conn).await?;
    info!("finished psql migrations");

    drop(conn);

    AlwaysCell::set(&DB, pool);
    Ok(())
}

/// Run all embedded refinery migrations against the given client. Used both by
/// [`init`] at startup and by the test harness to bring a throwaway database up
/// to the current schema.
pub async fn run_migrations(conn: &mut Client) -> Result<(), refinery::Error> {
    embedded::migrations::runner().run_async(conn).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use regex::Regex;

    use crate::test_harness::run_db_test;

    /// Queries are only checked when they run, and not every one of them has a test. So let the database
    /// parse all that the source contains.
    #[tokio::test]
    async fn every_statement_is_valid() {
        let literal = Regex::new(r##"(?s)r#"(.*?)"#|r?"((?:[^"\\]|\\.)*)""##).unwrap();
        let statement = Regex::new(r"^\s*(SELECT|INSERT INTO|UPDATE|DELETE FROM|WITH)\s").unwrap();
        let mut statements = Vec::new();
        for entry in walk(concat!(env!("CARGO_MANIFEST_DIR"), "/src").into()) {
            // Not what the tests use
            if entry.ends_with("test_harness.rs") {
                continue;
            }
            let source = std::fs::read_to_string(&entry).unwrap();
            let source = source.split("#[cfg(test)]\nmod tests").next().unwrap();
            for found in literal.captures_iter(source) {
                let sql = found.get(1).or(found.get(2)).unwrap().as_str().replace("\\\"", "\"");
                if statement.is_match(&sql) {
                    statements.push((entry.display().to_string(), sql));
                }
            }
        }
        assert!(statements.len() > 150, "only found {} statements", statements.len());

        run_db_test(async |db| {
            let mut errors = Vec::new();
            for (file, sql) in &statements {
                if let Err(e) = db.conn().prepare(sql).await {
                    errors.push(format!("{file}: {}\n{sql}", e.as_db_error().map_or(e.to_string(), ToString::to_string)));
                }
            }
            assert!(errors.is_empty(), "{}", errors.join("\n\n"));
        })
        .await;
    }

    fn walk(dir: std::path::PathBuf) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files.extend(walk(path));
            } else if path.extension().is_some_and(|x| x == "rs") {
                files.push(path);
            }
        }
        files
    }
}
