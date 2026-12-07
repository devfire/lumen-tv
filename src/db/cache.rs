//! `cache_entries` persistence. A row with `path IS NULL` is a negative
//! (origin 404) entry; positive rows point at a committed file under the
//! cache dir. The row and the file are not atomic together: a row whose
//! file vanished is treated as a miss by the cache, and a file with no row
//! is an orphan reaped by `gc`.

use sqlx::Row;

use crate::error::AppResult;

use super::Db;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheEntry {
    pub key: String,
    pub account_id: Option<i64>,
    /// `None` marks a negative (404) entry.
    pub path: Option<String>,
    pub bytes: i64,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub fetched_at: i64,
    pub last_access: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheSummary {
    pub positive_entries: i64,
    pub negative_entries: i64,
    pub total_bytes: i64,
}

fn cache_entry_from_row(row: &sqlx::sqlite::SqliteRow) -> AppResult<CacheEntry> {
    Ok(CacheEntry {
        key: row.try_get("key")?,
        account_id: row.try_get("account_id")?,
        path: row.try_get("path")?,
        bytes: row.try_get("bytes")?,
        content_type: row.try_get("content_type")?,
        etag: row.try_get("etag")?,
        fetched_at: row.try_get("fetched_at")?,
        last_access: row.try_get("last_access")?,
    })
}

impl Db {
    pub async fn get_cache_entry(&self, key: &str) -> AppResult<Option<CacheEntry>> {
        let row = sqlx::query(
            "SELECT key, account_id, path, bytes, content_type, etag, fetched_at, last_access \
             FROM cache_entries WHERE key = ?",
        )
        .bind(key)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(cache_entry_from_row).transpose()
    }

    /// Insert or replace a positive entry after its file is committed.
    pub async fn upsert_cache_entry(&self, entry: &CacheEntry) -> AppResult<()> {
        sqlx::query(
            "INSERT INTO cache_entries (key, account_id, path, bytes, content_type, etag, fetched_at, last_access) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(key) DO UPDATE SET account_id = excluded.account_id, path = excluded.path, \
               bytes = excluded.bytes, content_type = excluded.content_type, etag = excluded.etag, \
               fetched_at = excluded.fetched_at, last_access = excluded.last_access",
        )
        .bind(&entry.key)
        .bind(entry.account_id)
        .bind(&entry.path)
        .bind(entry.bytes)
        .bind(&entry.content_type)
        .bind(&entry.etag)
        .bind(entry.fetched_at)
        .bind(entry.last_access)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Record an origin 404 (negative entry, no file).
    pub async fn upsert_negative_cache_entry(
        &self,
        key: &str,
        account_id: i64,
        now_ms: i64,
    ) -> AppResult<()> {
        sqlx::query(
            "INSERT INTO cache_entries (key, account_id, path, bytes, content_type, etag, fetched_at, last_access) \
             VALUES (?, ?, NULL, 0, NULL, NULL, ?, ?) \
             ON CONFLICT(key) DO UPDATE SET account_id = excluded.account_id, path = NULL, bytes = 0, \
               content_type = NULL, etag = NULL, fetched_at = excluded.fetched_at, last_access = excluded.last_access",
        )
        .bind(key)
        .bind(account_id)
        .bind(now_ms)
        .bind(now_ms)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn touch_cache_entry(&self, key: &str, now_ms: i64) -> AppResult<()> {
        sqlx::query("UPDATE cache_entries SET last_access = ? WHERE key = ?")
            .bind(now_ms)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_cache_entry(&self, key: &str) -> AppResult<()> {
        sqlx::query("DELETE FROM cache_entries WHERE key = ?")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// All entries, least-recently-accessed first (eviction order).
    pub async fn list_cache_entries_lru(&self) -> AppResult<Vec<CacheEntry>> {
        let rows = sqlx::query(
            "SELECT key, account_id, path, bytes, content_type, etag, fetched_at, last_access \
             FROM cache_entries ORDER BY last_access ASC, key ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(cache_entry_from_row).collect()
    }

    /// Aggregate entry counts and total disk bytes for the admin status page.
    pub async fn cache_summary(&self) -> AppResult<CacheSummary> {
        let row = sqlx::query(
            "SELECT \
                 COALESCE(SUM(CASE WHEN path IS NOT NULL THEN 1 ELSE 0 END), 0) AS positive_entries, \
                 COALESCE(SUM(CASE WHEN path IS NULL THEN 1 ELSE 0 END), 0) AS negative_entries, \
                 COALESCE(SUM(CASE WHEN path IS NOT NULL THEN bytes ELSE 0 END), 0) AS total_bytes \
             FROM cache_entries",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(CacheSummary {
            positive_entries: row.try_get("positive_entries")?,
            negative_entries: row.try_get("negative_entries")?,
            total_bytes: row.try_get("total_bytes")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::AppError;

    #[tokio::test]
    async fn cache_entry_decode_type_mismatch_returns_db_error_instead_of_panicking() {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");

        // SQLite dynamic typing lets a non-integer value be written into an INTEGER column.
        sqlx::query(
            "INSERT INTO cache_entries (key, account_id, path, bytes, content_type, etag, fetched_at, last_access) \
             VALUES ('bad-row', NULL, 'ab/cd/bad.jpg', 'not-an-integer', 'image/jpeg', 'etag1', 100, 100)",
        )
        .execute(db.pool())
        .await
        .expect("insert corrupt row");

        let get_err = db
            .get_cache_entry("bad-row")
            .await
            .expect_err("type mismatch must return AppError::Db instead of panicking");
        assert!(matches!(get_err, AppError::Db(_)), "got {get_err:?}");

        let list_err = db
            .list_cache_entries_lru()
            .await
            .expect_err("list type mismatch must return AppError::Db instead of panicking");
        assert!(matches!(list_err, AppError::Db(_)), "got {list_err:?}");
    }
}
