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

impl Db {
    pub async fn get_cache_entry(&self, key: &str) -> AppResult<Option<CacheEntry>> {
        let row = sqlx::query(
            "SELECT key, account_id, path, bytes, content_type, etag, fetched_at, last_access \
             FROM cache_entries WHERE key = ?",
        )
        .bind(key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| CacheEntry {
            key: row.get("key"),
            account_id: row.get("account_id"),
            path: row.get("path"),
            bytes: row.get("bytes"),
            content_type: row.get("content_type"),
            etag: row.get("etag"),
            fetched_at: row.get("fetched_at"),
            last_access: row.get("last_access"),
        }))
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
        Ok(rows
            .into_iter()
            .map(|row| CacheEntry {
                key: row.get("key"),
                account_id: row.get("account_id"),
                path: row.get("path"),
                bytes: row.get("bytes"),
                content_type: row.get("content_type"),
                etag: row.get("etag"),
                fetched_at: row.get("fetched_at"),
                last_access: row.get("last_access"),
            })
            .collect())
    }
}
