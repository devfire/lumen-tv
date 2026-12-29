//! `cache_entries` persistence. A row with `path IS NULL` is a negative
//! (origin 404 or permanent rejection) entry; positive rows point at a
//! committed file under the cache dir. The row and the file are not atomic
//! together: a row whose file vanished is treated as a miss by the cache, and
//! a file with no row is an orphan reaped by `gc`.

use std::collections::HashSet;

use sqlx::Row;

use crate::error::{AppError, AppResult};

use super::Db;
use super::media::slideshow_eligible_sql;

/// Reason an item is negatively cached (`path IS NULL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegativeKind {
    NotFound,
    TooLarge,
    InvalidContentType,
}

impl NegativeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::TooLarge => "too_large",
            Self::InvalidContentType => "invalid_content_type",
        }
    }

    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw {
            "not_found" => Ok(Self::NotFound),
            "too_large" => Ok(Self::TooLarge),
            "invalid_content_type" => Ok(Self::InvalidContentType),
            other => Err(AppError::Internal(format!(
                "invalid cache_entries.negative_kind: {other:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheEntry {
    pub key: String,
    pub account_id: Option<i64>,
    pub provider_key: Option<String>,
    /// `None` marks a negative entry (see `negative_kind`).
    pub path: Option<String>,
    pub bytes: i64,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub negative_kind: Option<NegativeKind>,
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
    let raw_neg: Option<String> = row.try_get("negative_kind")?;
    let negative_kind = raw_neg.as_deref().map(NegativeKind::parse).transpose()?;
    Ok(CacheEntry {
        key: row.try_get("key")?,
        account_id: row.try_get("account_id")?,
        provider_key: row.try_get("provider_key")?,
        path: row.try_get("path")?,
        bytes: row.try_get("bytes")?,
        content_type: row.try_get("content_type")?,
        etag: row.try_get("etag")?,
        negative_kind,
        fetched_at: row.try_get("fetched_at")?,
        last_access: row.try_get("last_access")?,
    })
}

impl Db {
    pub async fn get_cache_entry(&self, key: &str) -> AppResult<Option<CacheEntry>> {
        let row = sqlx::query(
            "SELECT key, account_id, provider_key, path, bytes, content_type, etag, \
                    negative_kind, fetched_at, last_access \
             FROM cache_entries WHERE key = ?",
        )
        .bind(key)
        .fetch_optional(&self.read_pool)
        .await?;
        row.as_ref().map(cache_entry_from_row).transpose()
    }

    /// Insert or replace a positive entry after its file is committed.
    pub async fn upsert_cache_entry(&self, entry: &CacheEntry) -> AppResult<()> {
        sqlx::query(
            "INSERT INTO cache_entries \
             (key, account_id, provider_key, path, bytes, content_type, etag, \
              negative_kind, fetched_at, last_access) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(key) DO UPDATE SET account_id = excluded.account_id, \
               provider_key = excluded.provider_key, \
               path = excluded.path, bytes = excluded.bytes, content_type = excluded.content_type, \
               etag = excluded.etag, negative_kind = excluded.negative_kind, \
               fetched_at = excluded.fetched_at, last_access = excluded.last_access",
        )
        .bind(&entry.key)
        .bind(entry.account_id)
        .bind(&entry.provider_key)
        .bind(&entry.path)
        .bind(entry.bytes)
        .bind(&entry.content_type)
        .bind(&entry.etag)
        .bind(entry.negative_kind.map(NegativeKind::as_str))
        .bind(entry.fetched_at)
        .bind(entry.last_access)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Record a negative cache entry (origin 404 or permanent rejection, no file).
    pub async fn upsert_negative_cache_entry(
        &self,
        key: &str,
        account_id: i64,
        provider_key: Option<&str>,
        kind: NegativeKind,
        now_ms: i64,
    ) -> AppResult<()> {
        sqlx::query(
            "INSERT INTO cache_entries \
             (key, account_id, provider_key, path, bytes, content_type, etag, \
              negative_kind, fetched_at, last_access) \
             VALUES (?, ?, ?, NULL, 0, NULL, NULL, ?, ?, ?) \
             ON CONFLICT(key) DO UPDATE SET account_id = excluded.account_id, \
               provider_key = excluded.provider_key, \
               path = NULL, bytes = 0, content_type = NULL, etag = NULL, \
               negative_kind = excluded.negative_kind, \
               fetched_at = excluded.fetched_at, last_access = excluded.last_access",
        )
        .bind(key)
        .bind(account_id)
        .bind(provider_key)
        .bind(kind.as_str())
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

    /// Conditionally delete a cache entry only if its `fetched_at`,
    /// `last_access`, and `path` still match the snapshot taken earlier.
    /// Returns `true` iff a row was actually deleted so callers never unlink a
    /// concurrently refreshed object.
    pub async fn delete_cache_entry_if_unchanged(
        &self,
        key: &str,
        fetched_at: i64,
        last_access: i64,
        path: Option<&str>,
    ) -> AppResult<bool> {
        let res = sqlx::query(
            "DELETE FROM cache_entries \
             WHERE key = ? AND fetched_at = ? AND last_access = ? AND path IS ?",
        )
        .bind(key)
        .bind(fetched_at)
        .bind(last_access)
        .bind(path)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// All entries, least-recently-accessed first (eviction order).
    pub async fn list_cache_entries_lru(&self) -> AppResult<Vec<CacheEntry>> {
        let rows = sqlx::query(
            "SELECT key, account_id, provider_key, path, bytes, content_type, etag, \
                    negative_kind, fetched_at, last_access \
             FROM cache_entries ORDER BY last_access ASC, key ASC",
        )
        .fetch_all(&self.read_pool)
        .await?;
        rows.iter().map(cache_entry_from_row).collect()
    }

    /// Cache keys whose backing `media_items` row is missing (deleted/swept) or
    /// no longer slideshow-eligible (per `slideshow_eligible_sql!`: trashed,
    /// archived, locked, or a kind/provider that cannot be served).
    /// Used as defense-in-depth by GC to evict any cached files that raced an
    /// in-flight download or pre-dated sync-time purging.
    pub async fn list_ineligible_cache_keys(&self) -> AppResult<HashSet<String>> {
        let rows = sqlx::query(concat!(
            "SELECT c.key \
             FROM cache_entries c \
             LEFT JOIN media_items m \
               ON m.account_id = c.account_id \
              AND m.provider_key = c.provider_key \
             WHERE c.provider_key IS NOT NULL \
               AND (m.id IS NULL OR NOT (",
            slideshow_eligible_sql!(),
            "))",
        ))
        .fetch_all(&self.read_pool)
        .await?;
        let mut keys = HashSet::with_capacity(rows.len());
        for row in rows {
            keys.insert(row.try_get("key")?);
        }
        Ok(keys)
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
        .fetch_one(&self.read_pool)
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

    #[tokio::test]
    async fn delete_cache_entry_if_unchanged_checks_fetched_at_last_access_and_path() {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");

        let entry = CacheEntry {
            key: "k1".to_string(),
            account_id: None,
            provider_key: None,
            path: Some("aa/bb/k1-etag1.jpg".to_string()),
            bytes: 123,
            content_type: Some("image/jpeg".to_string()),
            etag: Some("etag1".to_string()),
            negative_kind: None,
            fetched_at: 1_000,
            last_access: 1_500,
        };
        db.upsert_cache_entry(&entry).await.expect("upsert");

        // Mismatched fetched_at, last_access, or path must not delete the row.
        assert!(
            !db.delete_cache_entry_if_unchanged("k1", 999, 1_500, Some("aa/bb/k1-etag1.jpg"))
                .await
                .expect("cas fetched_at")
        );
        assert!(
            !db.delete_cache_entry_if_unchanged("k1", 1_000, 1_501, Some("aa/bb/k1-etag1.jpg"))
                .await
                .expect("cas last_access")
        );
        assert!(
            !db.delete_cache_entry_if_unchanged("k1", 1_000, 1_500, Some("aa/bb/k1-etag2.jpg"))
                .await
                .expect("cas path")
        );
        assert!(
            !db.delete_cache_entry_if_unchanged("k1", 1_000, 1_500, None)
                .await
                .expect("cas null path")
        );
        assert!(db.get_cache_entry("k1").await.expect("get").is_some());

        // Exact match deletes the row and returns true.
        assert!(
            db.delete_cache_entry_if_unchanged("k1", 1_000, 1_500, Some("aa/bb/k1-etag1.jpg"))
                .await
                .expect("cas match")
        );
        assert!(db.get_cache_entry("k1").await.expect("get").is_none());

        // Also verify NULL path equality (`path IS ?`) for negative entries.
        let acct = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'n@b.c', 0)",
        )
        .execute(db.pool())
        .await
        .expect("acct")
        .last_insert_rowid();
        db.upsert_negative_cache_entry(
            "k_neg",
            acct,
            Some("MK_NEG"),
            NegativeKind::TooLarge,
            2_000,
        )
        .await
        .expect("upsert neg");
        assert!(
            !db.delete_cache_entry_if_unchanged("k_neg", 2_000, 2_000, Some("not-null"))
                .await
                .expect("neg mismatch")
        );
        assert!(
            db.delete_cache_entry_if_unchanged("k_neg", 2_000, 2_000, None)
                .await
                .expect("neg match")
        );
        assert!(db.get_cache_entry("k_neg").await.expect("get").is_none());
    }

    #[tokio::test]
    async fn list_ineligible_cache_keys_includes_deleted_media_items_and_spares_legacy_null_provider_key()
     {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");

        let acct = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'gc@b.c', 0)",
        )
        .execute(db.pool())
        .await
        .expect("acct")
        .last_insert_rowid();

        for (pk, provider, kind, trashed) in [
            ("MK_OK", "google", "photo", 0i64),
            ("MK_TRASHED", "google", "photo", 1i64),
            // Google videos are slideshow-eligible; Amazon videos are not (#42).
            ("MK_GVIDEO", "google", "video", 0i64),
            ("MK_AVIDEO", "amazon", "video", 0i64),
        ] {
            sqlx::query(
                "INSERT INTO media_items \
                 (account_id, provider, provider_key, dedup_key, kind, file_name, taken_at, updated_at, is_trashed) \
                 VALUES (?, ?, ?, ?, ?, 'p.jpg', 1000, 1000, ?)",
            )
            .bind(acct)
            .bind(provider)
            .bind(pk)
            .bind(format!("dedup-{pk}"))
            .bind(kind)
            .bind(trashed)
            .execute(db.pool())
            .await
            .expect("insert media");
        }

        let cases = [
            ("k_ok", Some("MK_OK")),
            ("k_trashed", Some("MK_TRASHED")),
            ("k_gvideo", Some("MK_GVIDEO")),
            ("k_avideo", Some("MK_AVIDEO")),
            ("k_deleted", Some("MK_DELETED")),
            ("k_legacy", None),
        ];
        for (key, provider_key) in cases {
            db.upsert_cache_entry(&CacheEntry {
                key: key.to_string(),
                account_id: Some(acct),
                provider_key: provider_key.map(str::to_string),
                path: Some(format!("aa/bb/{key}.jpg")),
                bytes: 42,
                content_type: Some("image/jpeg".to_string()),
                etag: Some("etag".to_string()),
                negative_kind: None,
                fetched_at: 1_000,
                last_access: 1_000,
            })
            .await
            .expect("upsert");
        }

        let ineligible = db.list_ineligible_cache_keys().await.expect("list");
        assert!(!ineligible.contains("k_ok"), "eligible item must be spared");
        assert!(
            !ineligible.contains("k_legacy"),
            "legacy NULL provider_key row must be spared"
        );
        assert!(
            ineligible.contains("k_trashed"),
            "trashed item must be flagged"
        );
        assert!(
            !ineligible.contains("k_gvideo"),
            "eligible Google video must be spared"
        );
        assert!(
            ineligible.contains("k_avideo"),
            "ineligible Amazon video must be flagged"
        );
        assert!(
            ineligible.contains("k_deleted"),
            "deleted item with no media_items row must be flagged"
        );
    }
}
