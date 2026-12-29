//! The `Db` constructors. Every connection is built from [`base_options`] so
//! the CLI and server paths cannot drift apart.

use std::path::Path;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

use crate::error::{AppError, AppResult};

use super::Db;

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum concurrent read-only SQLite connections for file-backed WAL
/// databases.
const READ_POOL_MAX_CONNECTIONS: u32 = 4;

fn base_options() -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .foreign_keys(true)
        .busy_timeout(BUSY_TIMEOUT)
}

fn read_only_options(path: &Path) -> SqliteConnectOptions {
    base_options()
        .filename(path)
        .read_only(true)
        .create_if_missing(false)
}

fn read_write_options(path: &Path) -> SqliteConnectOptions {
    base_options()
        .filename(path)
        .journal_mode(SqliteJournalMode::Wal)
}

async fn require_existing(path: &Path) -> AppResult<()> {
    match tokio::fs::metadata(path).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(AppError::config(format!(
            "database not found at {} (run `lumen init` first)",
            path.display()
        ))),
        Err(err) => Err(AppError::Io(err)),
    }
}

/// Open the single-connection write pool and, when `reader` is given, a
/// separate read pool. Without one, reads share the write connection.
async fn connect(
    writer: SqliteConnectOptions,
    reader: Option<SqliteConnectOptions>,
) -> AppResult<Db> {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(writer)
        .await?;
    let read_pool = match reader {
        None => pool.clone(),
        Some(options) => {
            let opened = SqlitePoolOptions::new()
                .max_connections(READ_POOL_MAX_CONNECTIONS)
                .connect_with(options)
                .await;
            match opened {
                Ok(read_pool) => read_pool,
                Err(err) => {
                    pool.close().await;
                    return Err(err.into());
                }
            }
        }
    };
    Ok(Db { pool, read_pool })
}

impl Db {
    /// Open the database read-write, creating it and its parent directories.
    pub async fn open(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let writer = read_write_options(path).create_if_missing(true);
        connect(writer, Some(read_only_options(path))).await
    }

    /// Open an existing SQLite database in read-write mode without creating
    /// parent directories or a missing database file.
    pub async fn open_existing(path: &Path) -> AppResult<Self> {
        require_existing(path).await?;
        let writer = read_write_options(path).create_if_missing(false);
        connect(writer, Some(read_only_options(path))).await
    }

    /// Open an existing SQLite database in read-only mode without creating
    /// parent directories, creating a missing database file, or changing the
    /// journal mode.
    pub async fn open_read_only(path: &Path) -> AppResult<Self> {
        require_existing(path).await?;
        connect(read_only_options(path), None).await
    }

    /// In-memory database for tests.
    pub async fn open_in_memory() -> AppResult<Self> {
        connect(base_options().in_memory(true), None).await
    }
}
