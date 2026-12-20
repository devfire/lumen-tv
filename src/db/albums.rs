//! Read-side lookup of synced albums (provider collections) for the TV API.
//!
//! Album membership is the set of media-item copies whose `collection_key`
//! points at the album; slideshow counts deduplicate those copies exactly
//! like the whole-library slideshow (one representative per
//! `(account_id, dedup_key)` group).

use std::sync::Arc;

use sqlx::{Row, SqliteExecutor};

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
    /// First-seen-by-server timestamp (ms since epoch): stamped on insert
    /// and preserved on resync (`ON CONFLICT` does not touch it). Providers
    /// send no album creation date, so this is when the album first
    /// appeared in the synced library, not when it was created upstream.
    pub created_at: i64,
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
        created_at: row.try_get("created_at")?,
    })
}

async fn list_albums_for_device_exec<'e, E>(
    executor: E,
    device_id: super::DeviceId,
) -> AppResult<Vec<AlbumSummary>>
where
    E: SqliteExecutor<'e>,
{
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
                a.collection_type, a.created_at, \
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
    .fetch_all(executor)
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
                    a.collection_type, a.created_at \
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
    ///
    /// Results are cached per `(device_id, library_generation)` in
    /// `self.slideshow_cache`; cache misses pin a single WAL read snapshot so
    /// the generation and window-sort query reflect the exact same state.
    pub async fn list_albums_for_device(
        &self,
        device_id: super::DeviceId,
    ) -> AppResult<Vec<AlbumSummary>> {
        let fast_gen = self.library_generation().await?;
        if let Some(cached) = self.slideshow_cache.get_albums(device_id.get(), fast_gen) {
            return Ok(cached.to_vec());
        }

        let mut tx = self.begin_read().await?;
        let generation = tx.library_generation().await?;
        if generation != fast_gen
            && let Some(cached) = self.slideshow_cache.get_albums(device_id.get(), generation)
        {
            tx.finish().await?;
            return Ok(cached.to_vec());
        }
        let summaries = list_albums_for_device_exec(&mut *tx.tx, device_id).await?;
        tx.finish().await?;

        let cached: Arc<[AlbumSummary]> = summaries.clone().into();
        self.slideshow_cache
            .insert_albums(device_id.get(), generation, cached);
        Ok(summaries)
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
             VALUES (?, ?, ?, 10, 1, 1, 1234, 0)",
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
        // Two copies of one photo in ALB1 (dedup D1) + one other photo + one
        // Google video (eligible), one `other` copy (ineligible), one library
        // copy outside the album.
        let winner = insert_copy(&db, account, "k1", "D1", Some("ALB1"), "photo").await;
        let _dupe = insert_copy(&db, account, "k2", "D1", Some("ALB1"), "photo").await;
        let _other_photo = insert_copy(&db, account, "k3", "D2", Some("ALB1"), "photo").await;
        let _video = insert_copy(&db, account, "k4", "D3", Some("ALB1"), "video").await;
        let _other_kind = insert_copy(&db, account, "k4b", "D3B", Some("ALB1"), "other").await;
        let _library = insert_copy(&db, account, "k5", "D4", Some("HOME"), "photo").await;

        let summaries = db
            .list_albums_for_device(crate::db::DeviceId(device_id))
            .await
            .expect("list");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].album.id, tokyo);
        assert_eq!(summaries[0].album.title.as_deref(), Some("Tokyo"));
        assert_eq!(summaries[0].album.created_at, 1234);
        assert_eq!(summaries[0].eligible_count, 3);
        assert_eq!(summaries[0].cover_media_id, Some(winner));

        let album = db
            .get_album_for_device(crate::db::DeviceId(device_id), crate::db::AlbumId(tokyo))
            .await
            .expect("get")
            .expect("visible album");
        let mut tx = db.begin_read().await.expect("begin_read");
        let mut ids = tx
            .list_eligible_photo_ids_in_album(device_id, &album)
            .await
            .expect("scoped ids");
        tx.finish().await.expect("finish");
        ids.sort_unstable();
        assert_eq!(ids.len(), 3);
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
        let _other_only = insert_album(&db, account, "ALB_OTHER", "Other").await;
        let _trashed_only = insert_album(&db, account, "ALB_TRASH", "Trashed").await;

        insert_copy(&db, account, "k_ok", "D_OK", Some("ALB_OK"), "photo").await;
        insert_copy(
            &db,
            account,
            "k_other",
            "D_OTHER",
            Some("ALB_OTHER"),
            "other",
        )
        .await;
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

    #[tokio::test]
    async fn list_albums_for_device_caches_by_generation_and_invalidates_on_mutations() {
        let (db, account, _other, device_id) = seed().await;
        let album_id = insert_album(&db, account, "ALB1", "Tokyo").await;
        let photo_id = insert_copy(&db, account, "k1", "D1", Some("ALB1"), "photo").await;
        let dev = crate::db::DeviceId(device_id);

        // First call populates the cache (1 miss, 0 hits).
        let first = db.list_albums_for_device(dev).await.expect("first");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].album.title.as_deref(), Some("Tokyo"));
        assert_eq!(db.slideshow_cache.album_stats(), (0, 1, 1));

        // Second call at the same generation is a cache hit.
        let second = db.list_albums_for_device(dev).await.expect("second");
        assert_eq!(second, first);
        assert_eq!(db.slideshow_cache.album_stats(), (1, 1, 1));

        // Unchanged resync bookkeeping (sync_generation / updated_at) must not
        // bump library_generation or invalidate the album cache.
        let gen_before = db.library_generation().await.expect("gen before");
        sqlx::query("UPDATE albums SET sync_generation = 2, updated_at = 999 WHERE id = ?")
            .bind(album_id)
            .execute(db.pool())
            .await
            .expect("touch sync_generation");
        assert_eq!(
            db.library_generation().await.expect("gen after"),
            gen_before
        );
        let third = db.list_albums_for_device(dev).await.expect("third");
        assert_eq!(third, first);
        assert_eq!(db.slideshow_cache.album_stats(), (2, 1, 1));

        // Renaming the album bumps library_generation and refreshes the cached title.
        sqlx::query("UPDATE albums SET title = 'Kyoto' WHERE id = ?")
            .bind(album_id)
            .execute(db.pool())
            .await
            .expect("rename album");
        assert!(db.library_generation().await.expect("gen renamed") > gen_before);
        let renamed = db.list_albums_for_device(dev).await.expect("renamed");
        assert_eq!(renamed.len(), 1);
        assert_eq!(renamed[0].album.title.as_deref(), Some("Kyoto"));
        assert_eq!(db.slideshow_cache.album_stats(), (2, 2, 1));

        // Changing album membership on media_items also invalidates the cache.
        sqlx::query("UPDATE media_items SET is_trashed = 1 WHERE id = ?")
            .bind(photo_id)
            .execute(db.pool())
            .await
            .expect("trash photo");
        let after_trash = db.list_albums_for_device(dev).await.expect("after trash");
        assert!(after_trash.is_empty());
        assert_eq!(db.slideshow_cache.album_stats(), (2, 3, 1));
    }
}
