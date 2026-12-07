//! Read-side lookup of synced media items: single-item lookup for image
//! serving, plus deduplicated eligible-photo queries for the slideshow.
//!
//! Slideshow eligibility (PLAN.md §Spike findings):
//! - belongs to an account linked to the requesting device (`device_accounts`),
//! - `kind = 'photo'`,
//! - not trashed, not archived, not locked,
//! - one deterministic representative per `(account_id, dedup_key)` group:
//!   highest `content_version`, then highest pixel area (`width * height`),
//!   then lowest `id`.

use sqlx::{QueryBuilder, Row, Sqlite};

use crate::error::AppResult;

use super::Db;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRecord {
    pub id: i64,
    pub account_id: i64,
    pub provider: String,
    /// Provider-native item key (Google media_key).
    pub provider_key: String,
    pub dedup_key: String,
    pub kind: String,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub content_version: i64,
    pub taken_at: i64,
    pub tz_offset: i64,
    pub location_name: Option<String>,
    pub is_trashed: bool,
    pub is_archived: bool,
    pub is_locked: bool,
}

fn record_from_row(row: &sqlx::sqlite::SqliteRow) -> MediaRecord {
    MediaRecord {
        id: row.get("id"),
        account_id: row.get("account_id"),
        provider: row.get("provider"),
        provider_key: row.get("provider_key"),
        dedup_key: row.get("dedup_key"),
        kind: row.get("kind"),
        width: row.get("width"),
        height: row.get("height"),
        content_version: row.get("content_version"),
        taken_at: row.get("taken_at"),
        tz_offset: row.get("tz_offset"),
        location_name: row.get("location_name"),
        is_trashed: row.get::<i64, _>("is_trashed") != 0,
        is_archived: row.get::<i64, _>("is_archived") != 0,
        is_locked: row.get::<i64, _>("is_locked") != 0,
    }
}

impl Db {
    pub async fn get_media_item(&self, media_id: i64) -> AppResult<Option<MediaRecord>> {
        let row = sqlx::query(
            "SELECT id, account_id, provider, provider_key, dedup_key, kind, width, height, \
                    content_version, taken_at, tz_offset, location_name, \
                    is_trashed, is_archived, is_locked \
             FROM media_items WHERE id = ?",
        )
        .bind(media_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(record_from_row))
    }

    /// Fetch media records for a small set of row ids (bound parameters only).
    pub async fn get_media_items_by_ids(&self, ids: &[i64]) -> AppResult<Vec<MediaRecord>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT id, account_id, provider, provider_key, dedup_key, kind, width, height, \
                    content_version, taken_at, tz_offset, location_name, \
                    is_trashed, is_archived, is_locked \
             FROM media_items WHERE id IN (",
        );
        let mut separated = qb.separated(", ");
        for &id in ids {
            separated.push_bind(id);
        }
        separated.push_unseparated(")");
        let rows = qb.build().fetch_all(&self.pool).await?;
        Ok(rows.iter().map(record_from_row).collect())
    }

    /// Return the row ids of all eligible deduplicated photos visible to
    /// `device_id` (one representative per `(account_id, dedup_key)` group).
    pub async fn list_eligible_photo_ids(&self, device_id: i64) -> AppResult<Vec<i64>> {
        let rows = sqlx::query(
            "WITH ranked AS ( \
                 SELECT \
                     m.id, \
                     ROW_NUMBER() OVER ( \
                         PARTITION BY m.account_id, \
                             CASE WHEN m.dedup_key = '' THEN m.provider_key ELSE m.dedup_key END \
                         ORDER BY \
                             m.content_version DESC, \
                             (COALESCE(m.width, 0) * COALESCE(m.height, 0)) DESC, \
                             m.id ASC \
                     ) AS rn \
                 FROM media_items m \
                 INNER JOIN device_accounts da \
                     ON da.account_id = m.account_id AND da.device_id = ? \
                 WHERE m.kind = 'photo' \
                   AND m.is_trashed = 0 \
                   AND m.is_archived = 0 \
                   AND m.is_locked = 0 \
             ) \
             SELECT id FROM ranked WHERE rn = 1",
        )
        .bind(device_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(|r| r.get::<i64, _>("id")).collect())
    }

    /// Exact count of eligible deduplicated photos visible to `device_id`.
    pub async fn count_eligible_photos(&self, device_id: i64) -> AppResult<u64> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM ( \
                 SELECT 1 \
                 FROM media_items m \
                 INNER JOIN device_accounts da \
                     ON da.account_id = m.account_id AND da.device_id = ? \
                 WHERE m.kind = 'photo' \
                   AND m.is_trashed = 0 \
                   AND m.is_archived = 0 \
                   AND m.is_locked = 0 \
                 GROUP BY m.account_id, \
                     CASE WHEN m.dedup_key = '' THEN m.provider_key ELSE m.dedup_key END \
             )",
        )
        .bind(device_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(u64::try_from(count.max(0)).unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn insert_account(db: &Db, email: &str) -> i64 {
        sqlx::query("INSERT INTO accounts (provider, email, created_at) VALUES ('google', ?, 0)")
            .bind(email)
            .execute(db.pool())
            .await
            .expect("insert account")
            .last_insert_rowid()
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_media(
        db: &Db,
        account_id: i64,
        key: &str,
        dedup: &str,
        kind: &str,
        w: Option<i64>,
        h: Option<i64>,
        content_version: i64,
        trashed: bool,
        archived: bool,
        locked: bool,
    ) -> i64 {
        sqlx::query(
            "INSERT INTO media_items \
             (account_id, provider, provider_key, dedup_key, kind, width, height, content_version, \
              is_trashed, is_archived, is_locked) \
             VALUES (?, 'google', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(account_id)
        .bind(key)
        .bind(dedup)
        .bind(kind)
        .bind(w)
        .bind(h)
        .bind(content_version)
        .bind(i64::from(trashed))
        .bind(i64::from(archived))
        .bind(i64::from(locked))
        .execute(db.pool())
        .await
        .expect("insert media")
        .last_insert_rowid()
    }

    #[tokio::test]
    async fn eligible_photos_dedup_representative_and_filtering() {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let a1 = insert_account(&db, "a1@example.com").await;
        let a2 = insert_account(&db, "a2@example.com").await;

        let (device, _tok) = db
            .create_device_direct("TV", &[a1], 1_000)
            .await
            .expect("device");

        // Group 1 (dedup "D1"): trashed high-version copy must lose to non-trashed;
        // among non-trashed copies, highest content_version wins.
        let _d1_trashed = insert_media(
            &db,
            a1,
            "k1_trashed",
            "D1",
            "photo",
            Some(4000),
            Some(3000),
            99,
            true,
            false,
            false,
        )
        .await;
        let _d1_low_ver = insert_media(
            &db,
            a1,
            "k1_low",
            "D1",
            "photo",
            Some(4000),
            Some(3000),
            1,
            false,
            false,
            false,
        )
        .await;
        let d1_winner = insert_media(
            &db,
            a1,
            "k1_win",
            "D1",
            "photo",
            Some(1920),
            Some(1080),
            5,
            false,
            false,
            false,
        )
        .await;

        // Group 2 (dedup "D2"): same content_version -> highest resolution wins.
        let _d2_small = insert_media(
            &db,
            a1,
            "k2_small",
            "D2",
            "photo",
            Some(1000),
            Some(1000),
            2,
            false,
            false,
            false,
        )
        .await;
        let d2_winner = insert_media(
            &db,
            a1,
            "k2_big",
            "D2",
            "photo",
            Some(4000),
            Some(3000),
            2,
            false,
            false,
            false,
        )
        .await;

        // Group 3 (dedup "D3"): same version and resolution -> lowest id wins.
        let d3_winner = insert_media(
            &db,
            a1,
            "k3_first",
            "D3",
            "photo",
            Some(2000),
            Some(1000),
            1,
            false,
            false,
            false,
        )
        .await;
        let _d3_second = insert_media(
            &db,
            a1,
            "k3_second",
            "D3",
            "photo",
            Some(2000),
            Some(1000),
            1,
            false,
            false,
            false,
        )
        .await;

        // Excluded items: video, archived, locked, and unlinked account a2.
        let _vid = insert_media(
            &db,
            a1,
            "k_vid",
            "DV",
            "video",
            Some(1920),
            Some(1080),
            1,
            false,
            false,
            false,
        )
        .await;
        let _arch = insert_media(
            &db,
            a1,
            "k_arch",
            "DA",
            "photo",
            Some(1920),
            Some(1080),
            1,
            false,
            true,
            false,
        )
        .await;
        let _locked = insert_media(
            &db,
            a1,
            "k_lock",
            "DL",
            "photo",
            Some(1920),
            Some(1080),
            1,
            false,
            false,
            true,
        )
        .await;
        let _other_acct = insert_media(
            &db,
            a2,
            "k_other",
            "D1",
            "photo",
            Some(4000),
            Some(3000),
            10,
            false,
            false,
            false,
        )
        .await;

        let mut ids = db.list_eligible_photo_ids(device.id).await.expect("list");
        ids.sort();
        let mut expected = vec![d1_winner, d2_winner, d3_winner];
        expected.sort();
        assert_eq!(ids, expected);
        assert_eq!(
            db.count_eligible_photos(device.id).await.expect("count"),
            3
        );
    }
}
