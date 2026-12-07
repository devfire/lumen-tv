//! SQLite access. Runtime-checked sqlx queries (chosen over the offline
//! `.sqlx` cache so `cargo build` never needs a live database or sqlx-cli).
//!
//! A single-connection pool serialises writers, which is the correct shape
//! for a single-household service: sync page transactions and cache inserts
//! can interleave at await points but never race a second writer. WAL mode
//! still lets the OS page cache serve reads efficiently from that connection.

use std::path::Path;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};

use crate::error::AppResult;

pub mod accounts;
pub mod cache;
pub mod devices;
pub mod media;
pub mod sync;
#[derive(Clone)]
pub struct Db {
    pool: SqlitePool,
}

impl Db {
    pub async fn open(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        Ok(Self { pool })
    }

    /// In-memory database for tests.
    pub async fn open_in_memory() -> AppResult<Self> {
        let options = SqliteConnectOptions::new()
            .in_memory(true)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        Ok(Self { pool })
    }

    pub async fn migrate(&self) -> AppResult<()> {
        sqlx::migrate!("./migrations").run(&self.pool).await?;
        Ok(())
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    pub async fn ping(&self) -> AppResult<()> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    /// Row counts for `lumen doctor` / readiness reporting.
    pub async fn counts(&self) -> AppResult<DbCounts> {
        let row = sqlx::query(
            "SELECT \
               (SELECT COUNT(*) FROM accounts) AS accounts, \
               (SELECT COUNT(*) FROM media_items) AS media_items, \
               (SELECT COUNT(*) FROM devices) AS devices, \
               (SELECT COUNT(*) FROM cache_entries) AS cache_entries",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(DbCounts {
            accounts: row.get("accounts"),
            media_items: row.get("media_items"),
            devices: row.get("devices"),
            cache_entries: row.get("cache_entries"),
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DbCounts {
    pub accounts: i64,
    pub media_items: i64,
    pub devices: i64,
    pub cache_entries: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn migrate_is_idempotent_and_schema_present() {
        let db = Db::open_in_memory().await.expect("open");
        db.migrate().await.expect("migrate 1");
        db.migrate().await.expect("migrate 2 (idempotent)");
        db.ping().await.expect("ping");
        let counts = db.counts().await.expect("counts");
        assert_eq!(counts.accounts, 0);
        assert_eq!(counts.media_items, 0);
    }

    #[tokio::test]
    async fn foreign_keys_enforced() {
        let db = Db::open_in_memory().await.expect("open");
        db.migrate().await.expect("migrate");
        // media_items.account_id references a missing account -> FK failure.
        let res = sqlx::query(
            "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind) \
             VALUES (999, 'google', 'k', 'd', 'photo')",
        )
        .execute(db.pool())
        .await;
        assert!(res.is_err(), "FK violation must fail");
    }

    #[tokio::test]
    async fn account_and_item_roundtrip() {
        let db = Db::open_in_memory().await.expect("open");
        db.migrate().await.expect("migrate");
        sqlx::query(
            "INSERT INTO accounts (id, provider, email, created_at) VALUES (1, 'google', 'a@b.c', 1)",
        )
        .execute(db.pool())
        .await
        .expect("account");
        sqlx::query(
            "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind) \
             VALUES (1, 'google', 'mk1', 'dd1', 'photo')",
        )
        .execute(db.pool())
        .await
        .expect("item");
        sqlx::query("INSERT INTO sync_state (account_id, status) VALUES (1, 'ready')")
            .execute(db.pool())
            .await
            .expect("sync_state");
        let counts = db.counts().await.expect("counts");
        assert_eq!(counts.accounts, 1);
        assert_eq!(counts.media_items, 1);
    }
}
