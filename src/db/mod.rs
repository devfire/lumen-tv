//! SQLite access. Runtime-checked sqlx queries (chosen over the offline
//! `.sqlx` cache so `cargo build` never needs a live database or sqlx-cli).
//!
//! A single-connection write pool serialises writers, which is the correct
//! shape for a single-household service: sync page transactions and cache
//! inserts can interleave at await points but never race a second writer.
//! File-backed WAL databases also open a separate read-only pool so concurrent
//! reads (`DeviceAuth`, image lookups, slideshow queries) do not queue behind
//! writes or each other.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};

use crate::error::{AppError, AppResult};
use crate::slideshow::SlideshowCache;

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Maximum concurrent read-only SQLite connections for file-backed WAL
/// databases.
const READ_POOL_MAX_CONNECTIONS: u32 = 4;

pub mod accounts;
pub(crate) mod albums;
pub(crate) mod cache;
pub mod devices;
pub(crate) mod media;
pub mod resync;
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
    read_pool: SqlitePool,
    pub(crate) slideshow_cache: Arc<SlideshowCache>,
}

async fn open_read_pool(path: &Path) -> AppResult<SqlitePool> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .create_if_missing(false)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new()
        .max_connections(READ_POOL_MAX_CONNECTIONS)
        .connect_with(options)
        .await?;
    Ok(pool)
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
        let read_pool = match open_read_pool(path).await {
            Ok(rp) => rp,
            Err(err) => {
                pool.close().await;
                return Err(err);
            }
        };
        Ok(Self {
            pool,
            read_pool,
            slideshow_cache: Arc::new(SlideshowCache::new()),
        })
    }

    /// Open an existing SQLite database in read-write mode without creating
    /// parent directories or a missing database file.
    pub async fn open_existing(path: &Path) -> AppResult<Self> {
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
            .create_if_missing(false)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        let read_pool = match open_read_pool(path).await {
            Ok(rp) => rp,
            Err(err) => {
                pool.close().await;
                return Err(err);
            }
        };
        Ok(Self {
            pool,
            read_pool,
            slideshow_cache: Arc::new(SlideshowCache::new()),
        })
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
        let read_pool = pool.clone();
        Ok(Self {
            pool,
            read_pool,
            slideshow_cache: Arc::new(SlideshowCache::new()),
        })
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
        let read_pool = pool.clone();
        Ok(Self {
            pool,
            read_pool,
            slideshow_cache: Arc::new(SlideshowCache::new()),
        })
    }

    pub async fn migrate(&self) -> AppResult<()> {
        MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    /// Read-only verification that `_sqlx_migrations` exists, has no failed
    /// migrations, and includes every migration compiled into this binary.
    /// Returns the number of applied migrations.
    pub async fn verify_migrations(&self) -> AppResult<usize> {
        let has_table: Option<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'",
        )
        .fetch_optional(&self.read_pool)
        .await?;
        if has_table.is_none() {
            return Err(AppError::config(
                "database schema is uninitialized (missing _sqlx_migrations; run `lumen init` first)",
            ));
        }

        let rows =
            sqlx::query("SELECT version, success FROM _sqlx_migrations ORDER BY version ASC")
                .fetch_all(&self.read_pool)
                .await?;

        let mut applied = HashSet::with_capacity(rows.len());
        for row in rows {
            let version: i64 = row.try_get("version")?;
            let success: bool = row.try_get("success")?;
            if !success {
                return Err(AppError::config(format!(
                    "database has incomplete/failed migration version {version}"
                )));
            }
            applied.insert(version);
        }

        let mut pending = Vec::new();
        for migration in MIGRATOR.iter() {
            if migration.migration_type.is_down_migration() {
                continue;
            }
            if !applied.contains(&migration.version) {
                pending.push(format!("{} ({})", migration.version, migration.description));
            }
        }

        if !pending.is_empty() {
            return Err(AppError::config(format!(
                "database has {} pending migration(s): {} (run `lumen init` or `lumen serve` to migrate)",
                pending.len(),
                pending.join(", ")
            )));
        }

        Ok(applied.len())
    }

    pub async fn close(&self) {
        self.read_pool.close().await;
        self.pool.close().await;
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    pub fn read_pool(&self) -> &SqlitePool {
        &self.read_pool
    }

    /// Begin a write transaction with `BEGIN IMMEDIATE` so SQLite acquires the
    /// write lock upfront and honors `busy_timeout` instead of failing
    /// immediately with `SQLITE_BUSY_SNAPSHOT` on a deferred read-to-write
    /// upgrade in WAL mode.
    pub(crate) async fn begin_immediate(
        &self,
    ) -> AppResult<sqlx::Transaction<'static, sqlx::Sqlite>> {
        Ok(self.pool.begin_with("BEGIN IMMEDIATE").await?)
    }

    /// Begin a read-only transaction (`BEGIN DEFERRED`) on the concurrent read
    /// pool that pins a consistent WAL MVCC snapshot on its first `SELECT`,
    /// preventing torn reads across multi-query reads.
    pub async fn begin_read(&self) -> AppResult<ReadTx<'_>> {
        let tx = self.read_pool.begin().await?;
        Ok(ReadTx { tx })
    }

    pub async fn ping(&self) -> AppResult<()> {
        sqlx::query("SELECT 1").execute(&self.read_pool).await?;
        Ok(())
    }

    /// Row counts for `lumen doctor` / readiness reporting.
    pub async fn counts(&self) -> AppResult<DbCounts> {
        let row = sqlx::query(
            "SELECT \
               (SELECT COUNT(*) FROM accounts) AS accounts, \
               (SELECT COUNT(*) FROM media_items) AS media_items, \
               (SELECT COUNT(*) FROM albums) AS albums, \
               (SELECT COUNT(*) FROM claimed_devices) AS devices, \
               (SELECT COUNT(*) FROM cache_entries) AS cache_entries",
        )
        .fetch_one(&self.read_pool)
        .await?;
        Ok(DbCounts {
            accounts: row.try_get("accounts")?,
            media_items: row.try_get("media_items")?,
            albums: row.try_get("albums")?,
            devices: row.try_get("devices")?,
            cache_entries: row.try_get("cache_entries")?,
        })
    }
}

/// Synchronously roll back a transaction on early-return error paths so any
/// SQLite write lock acquired by `BEGIN IMMEDIATE` is released before
/// returning, without masking the caller's domain error.
pub(crate) async fn rollback_tx(tx: sqlx::Transaction<'_, sqlx::Sqlite>) {
    if let Err(err) = tx.rollback().await {
        tracing::warn!(error = %err, "failed to roll back SQLite transaction");
    }
}

/// A read-only SQLite transaction holding a consistent WAL MVCC snapshot across
/// multiple `SELECT` statements.
///
/// Finish with [`Self::finish`] so the transaction closes synchronously instead
/// of deferring rollback to `Drop`.
#[must_use = "finish the read transaction with `.finish().await` to release the connection synchronously"]
pub struct ReadTx<'a> {
    pub(crate) tx: sqlx::Transaction<'a, sqlx::Sqlite>,
}

impl ReadTx<'_> {
    /// Close the read-only transaction synchronously, releasing its WAL read
    /// snapshot and returning the pooled connection.
    pub async fn finish(self) -> AppResult<()> {
        self.tx.commit().await?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DbCounts {
    pub accounts: i64,
    pub media_items: i64,
    pub albums: i64,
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

    use crate::test_support::TestDir;

    #[tokio::test]
    async fn open_existing_fails_when_missing_and_creates_nothing() {
        let dir = TestDir::new("existing-missing");
        let nested = dir.path().join("missing");
        let db_path = nested.join("lumen.db");

        let err = Db::open_existing(&db_path)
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
    async fn open_existing_opens_migrated_db_read_write() {
        let dir = TestDir::new("existing-rw");
        let db_path = dir.path().join("lumen.db");

        let init_db = Db::open(&db_path).await.expect("open init");
        init_db.migrate().await.expect("migrate");
        init_db.close().await;

        let rw = Db::open_existing(&db_path).await.expect("open existing");
        sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'rw@example.com', 1)",
        )
        .execute(rw.pool())
        .await
        .expect("write must succeed");
        assert_eq!(rw.counts().await.expect("counts").accounts, 1);
        rw.close().await;
    }

    #[tokio::test]
    async fn verify_migrations_checks_table_pending_and_failed_rows() {
        let db = Db::open_in_memory().await.expect("open");

        // Uninitialized DB has no _sqlx_migrations table.
        let err = db
            .verify_migrations()
            .await
            .expect_err("uninitialized db must fail");
        assert!(matches!(err, AppError::Config(_)));
        assert!(err.to_string().contains("_sqlx_migrations"));

        // Apply all migrations -> passes.
        db.migrate().await.expect("migrate");
        let applied = db.verify_migrations().await.expect("fully migrated");
        let expected = MIGRATOR
            .iter()
            .filter(|m| !m.migration_type.is_down_migration())
            .count();
        assert_eq!(applied, expected);

        // Simulate an outdated DB by deleting the latest migration row.
        let latest_version = MIGRATOR
            .iter()
            .filter(|m| !m.migration_type.is_down_migration())
            .map(|m| m.version)
            .max()
            .expect("at least one migration");
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = ?")
            .bind(latest_version)
            .execute(db.pool())
            .await
            .expect("delete latest migration row");
        let err = db
            .verify_migrations()
            .await
            .expect_err("pending migration must fail");
        assert!(matches!(err, AppError::Config(_)));
        assert!(err.to_string().contains("pending migration"));

        // Simulate a failed/incomplete migration row.
        sqlx::query("UPDATE _sqlx_migrations SET success = 0 WHERE version = (SELECT MIN(version) FROM _sqlx_migrations)")
            .execute(db.pool())
            .await
            .expect("mark failed");
        let err = db
            .verify_migrations()
            .await
            .expect_err("failed migration must fail");
        assert!(matches!(err, AppError::Config(_)));
        assert!(err.to_string().contains("incomplete/failed"));

        db.close().await;
    }

    #[tokio::test]
    async fn counts_excludes_pending_devices_and_includes_albums() {
        use crate::db::devices::PAIRING_TTL_MS;

        let db = Db::open_in_memory().await.expect("open");
        db.migrate().await.expect("migrate");

        let acct_id = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'c@example.com', 1)",
        )
        .execute(db.pool())
        .await
        .expect("account")
        .last_insert_rowid();

        sqlx::query(
            "INSERT INTO albums (account_id, provider_key, title, item_count, collection_type, \
                                 sync_generation, created_at, updated_at) \
             VALUES (?, 'ALB1', 'Summer', 3, 1, 1, 1, 1)",
        )
        .bind(acct_id)
        .execute(db.pool())
        .await
        .expect("album");

        // One claimed TV device.
        db.create_device_direct("Living Room TV", &[acct_id], 1_000)
            .await
            .expect("claimed device");

        // One approved-but-unclaimed pairing placeholder (NULL token_hash).
        let started = db
            .start_pairing(1_000, PAIRING_TTL_MS)
            .await
            .expect("start pairing");
        db.approve_pairing(&started.user_code, "Bedroom TV", &[acct_id], 1_500)
            .await
            .expect("approve pairing");

        let counts = db.counts().await.expect("counts");
        assert_eq!(counts.accounts, 1);
        assert_eq!(counts.albums, 1);
        assert_eq!(
            counts.devices, 1,
            "unclaimed device placeholder must not be counted"
        );
        db.close().await;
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
    async fn unclaimed_device_migration_keeps_links_and_hides_placeholder() {
        let db = Db::open_in_memory().await.expect("db");
        for sql in [
            include_str!("../../migrations/20261207000001_init.sql"),
            "INSERT INTO accounts (id, provider, created_at) VALUES (1, 'google', 1); \
             INSERT INTO devices (id, token_hash, created_at) \
                 VALUES (1, 'claimed', 1), (2, 'pending:x', 1); \
             INSERT INTO device_accounts (device_id, account_id) VALUES (1, 1), (2, 1); \
             INSERT INTO pairings \
                 (device_code_hash, user_code_hash, expires_at, approved_device_id, created_at) \
                 VALUES ('d', 'u', 9, 2, 1);",
            include_str!("../../migrations/20261229000013_unclaimed_device_null_token.sql"),
        ] {
            sqlx::raw_sql(sql)
                .execute(db.pool())
                .await
                .expect("migrate step");
        }

        let kept: (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM claimed_devices), \
                    (SELECT COUNT(*) FROM device_accounts), \
                    (SELECT approved_device_id FROM pairings)",
        )
        .fetch_one(db.pool())
        .await
        .expect("counts");
        assert_eq!(kept, (1, 2, 2));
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

    /// Hold an active WAL write lock on `writer_db` while `op` runs on another
    /// `Db` connection, committing `writer_db` after a short delay well within
    /// `busy_timeout(5s)`.
    ///
    /// A `BEGIN DEFERRED` read-then-write transaction immediately fails with
    /// `SQLITE_BUSY_SNAPSHOT` (bypassing `busy_timeout`), whereas
    /// `BEGIN IMMEDIATE` waits cleanly for `writer_db` to commit and succeeds.
    async fn run_against_concurrent_wal_writer<Fut, T>(writer_db: &Db, op: Fut) -> T
    where
        Fut: std::future::Future<Output = T>,
    {
        let mut writer_tx = writer_db
            .begin_immediate()
            .await
            .expect("begin writer immediate");
        // Write a row so the WAL write transaction holds the RESERVED/EXCLUSIVE
        // lock and advances the WAL frame on commit.
        sqlx::query(
            "INSERT INTO cache_entries \
             (key, account_id, path, bytes, content_type, etag, negative_kind, fetched_at, last_access) \
             VALUES ('wal-contention-marker', NULL, NULL, 0, NULL, NULL, 'not_found', 1, 1) \
             ON CONFLICT(key) DO UPDATE SET last_access = last_access + 1",
        )
        .execute(&mut *writer_tx)
        .await
        .expect("writer write");

        let holder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            writer_tx.commit().await.expect("writer commit");
        });

        let result = op.await;
        holder.await.expect("holder join");
        result
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upsert_google_account_waits_for_concurrent_wal_writer_instead_of_busy_snapshot() {
        use crate::crypto::{MasterKey, SecretText};

        let dir = TestDir::new("wal-upsert-account");
        let db_path = dir.path().join("lumen.db");
        let serve_db = Db::open(&db_path).await.expect("open serve db");
        serve_db.migrate().await.expect("migrate");
        let cli_db = Db::open(&db_path).await.expect("open cli db");
        let key = MasterKey::generate().expect("key");

        // Initial insert under concurrent WAL writer.
        let inserted = run_against_concurrent_wal_writer(&serve_db, async {
            cli_db
                .upsert_google_account(
                    &key,
                    "alice@example.com",
                    &SecretText::new("master-1"),
                    "android-1",
                )
                .await
        })
        .await
        .expect("insert must wait for busy_timeout instead of SQLITE_BUSY_SNAPSHOT");
        assert_eq!(inserted.secret_generation, 1);
        assert_eq!(
            inserted.master_token(&key).expect("decrypt").expose(),
            "master-1"
        );

        // Relink update under concurrent WAL writer.
        let relinked = run_against_concurrent_wal_writer(&serve_db, async {
            cli_db
                .upsert_google_account(
                    &key,
                    "alice@example.com",
                    &SecretText::new("master-2"),
                    "android-2",
                )
                .await
        })
        .await
        .expect("relink must wait for busy_timeout instead of SQLITE_BUSY_SNAPSHOT");
        assert_eq!(relinked.id, inserted.id);
        assert_eq!(relinked.secret_generation, 2);
        assert_eq!(
            relinked.master_token(&key).expect("decrypt").expose(),
            "master-2"
        );

        cli_db.close().await;
        serve_db.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pairing_approve_and_poll_wait_for_concurrent_wal_writer_instead_of_busy_snapshot() {
        use crate::crypto::sha256_hex;
        use crate::db::devices::{PAIRING_TTL_MS, PollOutcome};

        let dir = TestDir::new("wal-pairing");
        let db_path = dir.path().join("lumen.db");
        let serve_db = Db::open(&db_path).await.expect("open serve db");
        serve_db.migrate().await.expect("migrate");
        let cli_db = Db::open(&db_path).await.expect("open cli db");

        let acct_id = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'p@example.com', 0)",
        )
        .execute(serve_db.pool())
        .await
        .expect("account")
        .last_insert_rowid();

        let now = 1_700_000_000_000;
        let started = serve_db
            .start_pairing(now, PAIRING_TTL_MS)
            .await
            .expect("start pairing");
        let dc_hash = sha256_hex(started.device_code.expose().as_bytes());

        // CLI approves pairing while `lumen serve` holds a WAL write lock.
        let approved = run_against_concurrent_wal_writer(&serve_db, async {
            cli_db
                .approve_pairing(&started.user_code, "Den TV", &[acct_id], now + 1_000)
                .await
        })
        .await
        .expect("approve_pairing must wait for busy_timeout instead of SQLITE_BUSY_SNAPSHOT");
        assert_eq!(approved.name, "Den TV");

        // TV polls to claim device token while another process holds a WAL write lock.
        let outcome = run_against_concurrent_wal_writer(&cli_db, async {
            serve_db.poll_pairing(&dc_hash, now + 2_000).await
        })
        .await
        .expect("poll_pairing must wait for busy_timeout instead of SQLITE_BUSY_SNAPSHOT");
        let claimed_id = match outcome {
            PollOutcome::Approved { device_id, .. } => Some(device_id),
            PollOutcome::Pending => None,
        }
        .expect("expected Approved outcome");
        assert_eq!(claimed_id, approved.id);

        cli_db.close().await;
        serve_db.close().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn apply_sync_page_waits_for_concurrent_wal_writer() {
        use crate::db::sync::{SyncGenerationOp, SyncState};

        let dir = TestDir::new("wal-sync-page");
        let db_path = dir.path().join("lumen.db");
        let serve_db = Db::open(&db_path).await.expect("open serve db");
        serve_db.migrate().await.expect("migrate");
        let other_db = Db::open(&db_path).await.expect("open other db");

        let acct_id = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 's@example.com', 0)",
        )
        .execute(serve_db.pool())
        .await
        .expect("account")
        .last_insert_rowid();
        let cursor = serve_db.load_sync_cursor(acct_id).await.expect("cursor");

        let commit = run_against_concurrent_wal_writer(&other_db, async {
            serve_db
                .apply_sync_page(
                    acct_id,
                    &cursor,
                    &[],
                    &[],
                    &SyncState::Ready {
                        sync_token: "S1".to_string(),
                        cycle: None,
                    },
                    SyncGenerationOp::StampAndSweep { generation: 1 },
                    &[],
                    &[],
                )
                .await
        })
        .await
        .expect("apply_sync_page must wait for busy_timeout cleanly");
        assert_eq!(commit.cursor.version, Some(1));

        other_db.close().await;
        serve_db.close().await;
    }

    #[tokio::test]
    async fn read_tx_pins_wal_snapshot_across_concurrent_deletes_and_trash() {
        let dir = TestDir::new("wal-read-snapshot");
        let db_path = dir.path().join("lumen.db");
        let reader_db = Db::open(&db_path).await.expect("open reader");
        reader_db.migrate().await.expect("migrate");
        let writer_db = Db::open(&db_path).await.expect("open writer");

        let acct_id = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'snap@example.com', 0)",
        )
        .execute(writer_db.pool())
        .await
        .expect("account")
        .last_insert_rowid();
        let (device, _tok) = writer_db
            .create_device_direct("TV", &[acct_id], 1_000)
            .await
            .expect("device");
        let album_id = sqlx::query(
            "INSERT INTO albums (account_id, provider_key, title, item_count, collection_type, \
                                 sync_generation, created_at, updated_at) \
             VALUES (?, 'ALB1', 'Trips', 2, 1, 1, 0, 0)",
        )
        .bind(acct_id)
        .execute(writer_db.pool())
        .await
        .expect("album")
        .last_insert_rowid();
        let p1 = sqlx::query(
            "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind, collection_key) \
             VALUES (?, 'google', 'k1', 'd1', 'photo', 'ALB1')",
        )
        .bind(acct_id)
        .execute(writer_db.pool())
        .await
        .expect("p1")
        .last_insert_rowid();
        let p2 = sqlx::query(
            "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind, collection_key) \
             VALUES (?, 'google', 'k2', 'd2', 'photo', 'ALB1')",
        )
        .bind(acct_id)
        .execute(writer_db.pool())
        .await
        .expect("p2")
        .last_insert_rowid();

        let album = reader_db
            .get_album_for_device(device.id, album_id)
            .await
            .expect("get album")
            .expect("album exists");

        // Pin WAL read snapshot on `reader_db`.
        let mut tx = reader_db.begin_read().await.expect("begin_read");
        let ids = tx
            .list_eligible_media_ids(device.id)
            .await
            .expect("list ids");
        assert_eq!(ids.len(), 2);
        let album_ids = tx
            .list_eligible_media_ids_in_album(device.id, &album)
            .await
            .expect("list album ids");
        assert_eq!(album_ids.len(), 2);

        // Concurrently delete p1 and trash p2 on `writer_db` and commit.
        sqlx::query("DELETE FROM media_items WHERE id = ?")
            .bind(p1)
            .execute(writer_db.pool())
            .await
            .expect("delete p1");
        sqlx::query("UPDATE media_items SET is_trashed = 1 WHERE id = ?")
            .bind(p2)
            .execute(writer_db.pool())
            .await
            .expect("trash p2");

        // Inside `tx`, both items remain visible and eligible from the pinned snapshot.
        let records = tx
            .media_by_ids_for_device(device.id, &ids)
            .await
            .expect("batch fetch in snapshot");
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|r| r.is_slideshow_eligible()));
        tx.finish().await.expect("finish read tx");

        // After closing the read transaction, new queries observe the committed changes.
        let mut post_tx = reader_db.begin_read().await.expect("post-tx begin_read");
        assert!(
            post_tx
                .list_eligible_media_ids(device.id)
                .await
                .expect("post-tx list")
                .is_empty()
        );
        post_tx.finish().await.expect("post-tx finish");
        assert!(
            reader_db
                .media_for_device(device.id, p1)
                .await
                .expect("post-tx get")
                .is_none()
        );

        writer_db.close().await;
        reader_db.close().await;
    }

    #[tokio::test]
    async fn file_db_read_pool_serves_reads_while_write_transaction_is_open() {
        let dir = TestDir::new("wal-read-pool");
        let db_path = dir.path().join("lumen.db");
        let db = Db::open(&db_path).await.expect("open");
        db.migrate().await.expect("migrate");

        let acct_id = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'rp@example.com', 0)",
        )
        .execute(db.pool())
        .await
        .expect("account")
        .last_insert_rowid();
        let photo_id = sqlx::query(
            "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind) \
             VALUES (?, 'google', 'k1', 'd1', 'photo')",
        )
        .bind(acct_id)
        .execute(db.pool())
        .await
        .expect("photo")
        .last_insert_rowid();

        let (device, _tok) = db
            .create_device_direct("TV", &[acct_id], 1_000)
            .await
            .expect("device");

        // Hold the sole write connection open in an uncommitted transaction.
        // With a separate read pool, reads on the same `Db` must proceed without
        // blocking or timing out.
        let mut write_tx = db.begin_immediate().await.expect("begin_immediate");
        sqlx::query(
            "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind) \
             VALUES (?, 'google', 'k2', 'd2', 'photo')",
        )
        .bind(acct_id)
        .execute(&mut *write_tx)
        .await
        .expect("insert in write tx");

        db.ping().await.expect("ping while write tx is open");
        let item = db
            .media_for_device(device.id, photo_id)
            .await
            .expect("media_for_device while write tx is open")
            .expect("committed photo visible");
        assert_eq!(item.provider_key, "k1");
        let counts_during = db.counts().await.expect("counts while write tx is open");
        assert_eq!(counts_during.media_items, 1);

        // Multiple concurrent ReadTx snapshots can also coexist while the writer is open.
        let mut r1 = db.begin_read().await.expect("r1");
        let mut r2 = db.begin_read().await.expect("r2");
        assert_eq!(
            r1.library_generation().await.expect("r1 gen"),
            r2.library_generation().await.expect("r2 gen"),
        );
        r1.finish().await.expect("r1 finish");
        r2.finish().await.expect("r2 finish");

        // Commit the write and confirm the read pool immediately sees the new row.
        write_tx.commit().await.expect("commit write tx");
        let counts_after = db.counts().await.expect("counts after commit");
        assert_eq!(counts_after.media_items, 2);

        db.close().await;
    }
}
