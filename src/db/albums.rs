//! Read-side lookup of synced albums (provider collections) for the TV API.
//!
//! Album membership is the set of media-item copies whose `collection_key`
//! points at the album; slideshow counts deduplicate those copies exactly
//! like the whole-library slideshow (one representative per
//! `(account_id, dedup_key)` group).

use sqlx::Row;

use crate::error::AppResult;

use super::Db;
use super::media::slideshow_eligible_sql;

/// One album row as stored by sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlbumRecord {
    pub id: i64,
    pub account_id: i64,
    /// Provider-native collection key (Google collection media key).
    pub provider_key: String,
    pub title: Option<String>,
    /// Provider-reported item count (may include videos / non-eligible
    /// copies; the slideshow-visible count is computed separately).
    pub provider_item_count: i64,
    pub collection_type: i64,
}

/// Album plus its slideshow-visible (eligible, deduplicated) photo count and
/// a cover media id for TV pickers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlbumSummary {
    pub album: AlbumRecord,
    pub eligible_count: u64,
    pub cover_media_id: Option<i64>,
}

fn album_from_row(row: &sqlx::sqlite::SqliteRow) -> AppResult<AlbumRecord> {
    Ok(AlbumRecord {
        id: row.try_get("id")?,
        account_id: row.try_get("account_id")?,
        provider_key: row.try_get("provider_key")?,
        title: row.try_get("title")?,
        provider_item_count: row.try_get("item_count")?,
        collection_type: row.try_get("collection_type")?,
    })
}

impl Db {
    /// Fetch one album visible to `device_id` (via `device_accounts`), or
    /// `None` if it does not exist or is not linked to the device.
    pub async fn get_album_for_device(
        &self,
        device_id: super::DeviceId,
        album_id: super::AlbumId,
    ) -> AppResult<Option<AlbumRecord>> {
        let row = sqlx::query(
            "SELECT a.id, a.account_id, a.provider_key, a.title, a.item_count, \
                    a.collection_type \
             FROM albums a \
             INNER JOIN device_accounts da \
                 ON da.account_id = a.account_id AND da.device_id = ? \
             WHERE a.id = ?",
        )
        .bind(device_id.get())
        .bind(album_id.get())
        .fetch_optional(&self.read_pool)
        .await?;
        row.as_ref().map(album_from_row).transpose()
    }

    /// List all albums visible to `device_id` that have at least one eligible
    /// slideshow photo, ordered by title, each with its eligible deduplicated
    /// photo count and a deterministic cover (lowest representative media id).
    pub async fn list_albums_for_device(
        &self,
        device_id: super::DeviceId,
    ) -> AppResult<Vec<AlbumSummary>> {
        let rows = sqlx::query(concat!(
            "WITH ranked AS ( \
                 SELECT \
                     m.id, m.account_id, m.collection_key, \
                     ROW_NUMBER() OVER ( \
                         PARTITION BY m.account_id, m.collection_key, \
                             CASE WHEN m.dedup_key = '' THEN m.provider_key ELSE m.dedup_key END \
                         ORDER BY \
                             m.content_version DESC, \
                             (COALESCE(m.width, 0) * COALESCE(m.height, 0)) DESC, \
                             m.id ASC \
                     ) AS rn \
                 FROM media_items m \
                 INNER JOIN device_accounts da \
                     ON da.account_id = m.account_id AND da.device_id = ? \
                 WHERE m.collection_key IS NOT NULL \
                   AND ",
            slideshow_eligible_sql!(),
            " \
             ) \
             SELECT a.id, a.account_id, a.provider_key, a.title, a.item_count, \
                    a.collection_type, \
                    COUNT(r.id) AS eligible_count, \
                    MIN(r.id) AS cover_media_id \
             FROM albums a \
             INNER JOIN device_accounts da \
                 ON da.account_id = a.account_id AND da.device_id = ? \
             LEFT JOIN ranked r \
                 ON r.account_id = a.account_id \
                AND r.collection_key = a.provider_key AND r.rn = 1 \
             GROUP BY a.id \
             HAVING COUNT(r.id) > 0 \
             ORDER BY (a.title IS NULL OR a.title = ''), a.title, a.id"
        ))
        .bind(device_id.get())
        .bind(device_id.get())
        .fetch_all(&self.read_pool)
        .await?;
        rows.iter()
            .map(|row| {
                let eligible: i64 = row.try_get("eligible_count")?;
                Ok(AlbumSummary {
                    album: album_from_row(row)?,
                    eligible_count: u64::try_from(eligible.max(0)).unwrap_or(0),
                    cover_media_id: row.try_get("cover_media_id")?,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn seed() -> (Db, i64, i64, i64) {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let account = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'a@b.c', 0)",
        )
        .execute(db.pool())
        .await
        .expect("account")
        .last_insert_rowid();
        let other = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'x@y.z', 0)",
        )
        .execute(db.pool())
        .await
        .expect("other account")
        .last_insert_rowid();
        let (device, _tok) = db
            .create_device_direct("TV", &[account], 1_000)
            .await
            .expect("device");
        (db, account, other, device.id)
    }

    async fn insert_album(db: &Db, account: i64, key: &str, title: &str) -> i64 {
        sqlx::query(
            "INSERT INTO albums (account_id, provider_key, title, item_count, collection_type, \
                                 sync_generation, created_at, updated_at) \
             VALUES (?, ?, ?, 10, 1, 1, 0, 0)",
        )
        .bind(account)
        .bind(key)
        .bind(title)
        .execute(db.pool())
        .await
        .expect("album")
        .last_insert_rowid()
    }

    async fn insert_copy(
        db: &Db,
        account: i64,
        key: &str,
        dedup: &str,
        collection: Option<&str>,
        kind: &str,
    ) -> i64 {
        sqlx::query(
            "INSERT INTO media_items \
             (account_id, provider, provider_key, dedup_key, kind, collection_key) \
             VALUES (?, 'google', ?, ?, ?, ?)",
        )
        .bind(account)
        .bind(key)
        .bind(dedup)
        .bind(kind)
        .bind(collection)
        .execute(db.pool())
        .await
        .expect("media")
        .last_insert_rowid()
    }

    #[tokio::test]
    async fn albums_list_scoped_ids_and_device_visibility() {
        let (db, account, other, device_id) = seed().await;
        let tokyo = insert_album(&db, account, "ALB1", "Tokyo").await;
        let _hidden = insert_album(&db, other, "ALB2", "Hidden").await;
        // Two copies of one photo in ALB1 (dedup D1) + one other photo,
        // one video copy (ineligible), one library copy outside the album.
        let winner = insert_copy(&db, account, "k1", "D1", Some("ALB1"), "photo").await;
        let _dupe = insert_copy(&db, account, "k2", "D1", Some("ALB1"), "photo").await;
        let _other_photo = insert_copy(&db, account, "k3", "D2", Some("ALB1"), "photo").await;
        let _video = insert_copy(&db, account, "k4", "D3", Some("ALB1"), "video").await;
        let _library = insert_copy(&db, account, "k5", "D4", Some("HOME"), "photo").await;

        let summaries = db
            .list_albums_for_device(crate::db::DeviceId(device_id))
            .await
            .expect("list");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].album.id, tokyo);
        assert_eq!(summaries[0].album.title.as_deref(), Some("Tokyo"));
        assert_eq!(summaries[0].eligible_count, 2);
        assert_eq!(summaries[0].cover_media_id, Some(winner));

        let album = db
            .get_album_for_device(crate::db::DeviceId(device_id), crate::db::AlbumId(tokyo))
            .await
            .expect("get")
            .expect("visible album");
        let mut ids = db
            .list_eligible_photo_ids_in_album(device_id, &album)
            .await
            .expect("scoped ids");
        ids.sort_unstable();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&winner));

        // Album on an unlinked account is invisible.
        let hidden_id: i64 =
            sqlx::query_scalar("SELECT id FROM albums WHERE provider_key = 'ALB2'")
                .fetch_one(db.pool())
                .await
                .expect("hidden id");
        assert!(
            db.get_album_for_device(
                crate::db::DeviceId(device_id),
                crate::db::AlbumId(hidden_id)
            )
            .await
            .expect("get hidden")
            .is_none()
        );
    }

    #[tokio::test]
    async fn list_albums_for_device_excludes_zero_eligible_photo_albums() {
        let (db, account, _other, device_id) = seed().await;
        let visible = insert_album(&db, account, "ALB_OK", "Visible").await;
        let _empty = insert_album(&db, account, "ALB_EMPTY", "Empty").await;
        let _video_only = insert_album(&db, account, "ALB_VID", "Videos").await;
        let _trashed_only = insert_album(&db, account, "ALB_TRASH", "Trashed").await;

        insert_copy(&db, account, "k_ok", "D_OK", Some("ALB_OK"), "photo").await;
        insert_copy(&db, account, "k_vid", "D_VID", Some("ALB_VID"), "video").await;
        let trashed_id =
            insert_copy(&db, account, "k_tr", "D_TR", Some("ALB_TRASH"), "photo").await;
        sqlx::query("UPDATE media_items SET is_trashed = 1 WHERE id = ?")
            .bind(trashed_id)
            .execute(db.pool())
            .await
            .expect("trash");

        let summaries = db
            .list_albums_for_device(crate::db::DeviceId(device_id))
            .await
            .expect("list");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].album.id, visible);
        assert_eq!(summaries[0].eligible_count, 1);
        assert!(summaries[0].cover_media_id.is_some());
    }
}
