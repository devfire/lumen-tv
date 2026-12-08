//! SQLite access. Runtime-checked sqlx queries (chosen over the offline
//! `.sqlx` cache so `cargo build` never needs a live database or sqlx-cli).
//!
//! A single-connection pool serialises writers, which is the correct shape
//! for a single-household service: sync page transactions and cache inserts
//! can interleave at await points but never race a second writer. WAL mode
//! still lets the OS page cache serve reads efficiently from that connection.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};

use crate::error::{AppError, AppResult};

pub mod accounts;
pub mod albums;
pub mod cache;
pub mod devices;
pub mod media;
pub mod sync;

/// Current UTC wall-clock time in milliseconds since Unix epoch.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct Db {
    pool: SqlitePool,
}

impl Db {
    pub async fn open(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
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

    /// Open an existing SQLite database in read-only mode without creating
    /// parent directories, creating a missing database file, or changing the
    /// journal mode.
    pub async fn open_read_only(path: &Path) -> AppResult<Self> {
        match tokio::fs::metadata(path).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(AppError::config(format!(
                    "database not found at {} (run `lumen init` first)",
                    path.display()
                )));
            }
            Err(err) => return Err(AppError::Io(err)),
        }
        let options = SqliteConnectOptions::new()
            .filename(path)
            .read_only(true)
            .create_if_missing(false)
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

    pub async fn close(&self) {
        self.pool.close().await;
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
            accounts: row.try_get("accounts")?,
            media_items: row.try_get("media_items")?,
            devices: row.try_get("devices")?,
            cache_entries: row.try_get("cache_entries")?,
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

    struct TestDir(std::path::PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let mut raw = [0u8; 8];
            getrandom::fill(&mut raw).expect("rng");
            let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            let path = std::env::temp_dir().join(format!("lumen-db-test-{label}-{hex}"));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    #[tokio::test]
    async fn open_read_only_fails_when_missing_and_creates_nothing() {
        let dir = TestDir::new("ro-missing");
        let nested = dir.path().join("missing");
        let db_path = nested.join("lumen.db");

        let err = Db::open_read_only(&db_path)
            .await
            .err()
            .expect("missing db must fail");
        assert!(
            matches!(err, AppError::Config(_)),
            "expected config error, got {err:?}"
        );
        assert!(!db_path.exists());
        assert!(!nested.exists());
    }

    #[tokio::test]
    async fn open_read_only_reads_migrated_db_and_rejects_writes() {
        let dir = TestDir::new("ro-migrated");
        let db_path = dir.path().join("lumen.db");

        let rw = Db::open(&db_path).await.expect("open rw");
        rw.migrate().await.expect("migrate");
        rw.close().await;

        let ro = Db::open_read_only(&db_path).await.expect("open ro");
        ro.ping().await.expect("ping");
        let counts = ro.counts().await.expect("counts");
        assert_eq!(counts.accounts, 0);

        let write_res = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'x@y.z', 1)",
        )
        .execute(ro.pool())
        .await;
        assert!(
            write_res.is_err(),
            "read-only connection must reject writes"
        );
        ro.close().await;
    }

    #[tokio::test]
    async fn open_read_only_does_not_mutate_unmigrated_db() {
        let dir = TestDir::new("ro-unmigrated");
        let db_path = dir.path().join("lumen.db");
        std::fs::write(&db_path, b"").expect("create empty file");

        let ro = Db::open_read_only(&db_path).await.expect("open empty ro");
        assert!(
            ro.counts().await.is_err(),
            "unmigrated db must fail schema query"
        );
        ro.close().await;

        assert_eq!(
            std::fs::metadata(&db_path).expect("meta").len(),
            0,
            "open_read_only must not mutate an empty database file"
        );
    }

    #[tokio::test]
    async fn open_read_only_preserves_delete_journal_mode() {
        let dir = TestDir::new("ro-delete-mode");
        let db_path = dir.path().join("lumen.db");

        // Create a migrated DB explicitly in DELETE journal mode.
        let options = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Delete);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .expect("open delete-mode db");
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("migrate");
        pool.close().await;

        let ro = Db::open_read_only(&db_path)
            .await
            .expect("open delete-mode db read-only");
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(ro.pool())
            .await
            .expect("pragma");
        assert_eq!(
            mode.to_lowercase(),
            "delete",
            "open_read_only must not switch journal mode"
        );
        ro.close().await;
    }

    #[tokio::test]
    async fn unique_constraints_migration_normalizes_existing_emails() {
        let db = Db::open_in_memory().await.expect("db");
        // Apply initial schema only, insert a mixed-case email, then apply the v2 migration.
        sqlx::raw_sql(include_str!("../../migrations/20261207000001_init.sql"))
            .execute(db.pool())
            .await
            .expect("init schema");
        sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', '  Mixed@Example.COM  ', 1)",
        )
        .execute(db.pool())
        .await
        .expect("seed mixed-case email");

        sqlx::raw_sql(include_str!(
            "../../migrations/20261207000002_unique_constraints.sql"
        ))
        .execute(db.pool())
        .await
        .expect("apply unique constraints migration");

        let email: String = sqlx::query_scalar("SELECT email FROM accounts")
            .fetch_one(db.pool())
            .await
            .expect("select email");
        assert_eq!(email, "mixed@example.com");
    }

    #[tokio::test]
    async fn migration_v5_preserves_preexisting_sync_state_and_media_items() {
        use crate::db::sync::SyncState;

        let db = Db::open_in_memory().await.expect("db");
        for sql in [
            include_str!("../../migrations/20261207000001_init.sql"),
            include_str!("../../migrations/20261207000002_unique_constraints.sql"),
            include_str!("../../migrations/20261207000003_sync_relink_guards.sql"),
            include_str!("../../migrations/20261207000004_cache_negative_kind.sql"),
        ] {
            sqlx::raw_sql(sql)
                .execute(db.pool())
                .await
                .expect("pre-v5 migration");
        }

        let id = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'u@example.com', 1)",
        )
        .execute(db.pool())
        .await
        .expect("account")
        .last_insert_rowid();
        sqlx::query(
            "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind) \
             VALUES (?, 'google', 'PRE_V5', 'd1', 'photo')",
        )
        .bind(id)
        .execute(db.pool())
        .await
        .expect("media item");
        sqlx::query(
            "INSERT INTO sync_state (account_id, status, sync_token, resume_token, version) \
             VALUES (?, 'initializing', 'S1', 'R1', 3)",
        )
        .bind(id)
        .execute(db.pool())
        .await
        .expect("sync_state");

        sqlx::raw_sql(include_str!(
            "../../migrations/20261207000005_resumable_delta_and_sync_generation.sql"
        ))
        .execute(db.pool())
        .await
        .expect("apply v5 migration");

        let cursor = db.load_sync_cursor(id).await.expect("load cursor");
        assert_eq!(cursor.version, Some(3));
        assert_eq!(cursor.sync_generation, 0);
        assert_eq!(
            cursor.state,
            SyncState::Initializing {
                resume_token: "R1".to_string(),
                pending_sync_token: Some("S1".to_string()),
            }
        );

        let item_gen: i64 = sqlx::query_scalar(
            "SELECT sync_generation FROM media_items WHERE account_id = ? AND provider_key = 'PRE_V5'",
        )
        .bind(id)
        .fetch_one(db.pool())
        .await
        .expect("item gen");
        assert_eq!(item_gen, 0);
    }
}
