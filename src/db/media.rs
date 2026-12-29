//! Read-side lookup of synced media items for serving, plus deduplicated
//! eligible-media queries for the slideshow.
//!
//! Every query returning a [`MediaRecord`] is scoped to a device and filtered
//! by eligibility, so holding a record means that device may be served it.
//!
//! Slideshow eligibility:
//! - belongs to an account linked to the requesting device (`device_accounts`),
//! - a photo, or a Google video,
//! - not trashed, not archived, not locked,
//! - one deterministic representative per `(account_id, dedup_key)` group:
//!   highest `content_version`, then highest pixel area (`width * height`),
//!   then lowest `id`.
//!
//! A Google library holds many visible copies of one photo, and `dedup_key`
//! groups exactly those copies. Google's `is_canonical` flag does not (most of
//! a library is non-canonical), so it is never used as a filter.

use sqlx::{QueryBuilder, Row, Sqlite, SqliteExecutor};

use crate::error::{AppError, AppResult};
use crate::providers::{MediaKind, ProviderKind};

use super::{Db, DeviceId, ReadTx};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRecord {
    pub id: i64,
    pub account_id: i64,
    pub provider: ProviderKind,
    /// Provider-native item key (Google media_key).
    pub provider_key: String,
    pub dedup_key: String,
    pub kind: MediaKind,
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

/// SQL `WHERE` predicate (on table alias `m`) matching [`is_slideshow_eligible`].
///
/// Defined as a macro so queries stay `&'static str` (satisfying `sqlx::SqlSafeStr`
/// with zero runtime allocation). Keep in lockstep with
/// [`is_slideshow_eligible`]; unit tests verify both agree across
/// every combination of `(kind, is_trashed, is_archived, is_locked)`.
macro_rules! slideshow_eligible_sql {
    () => {
        "(m.kind = 'photo' OR (m.kind = 'video' AND m.provider = 'google')) AND m.is_trashed = 0 AND m.is_archived = 0 AND m.is_locked = 0"
    };
}
pub(crate) use slideshow_eligible_sql;

/// Shared slideshow-eligibility predicate; keep in lockstep with
/// [`slideshow_eligible_sql!`]. Every eligibility decision (slideshow,
/// media serving, cache GC, sync-time cache purge) goes through this fn or
/// that macro.
#[must_use]
pub(crate) fn is_slideshow_eligible(
    kind: MediaKind,
    provider: ProviderKind,
    is_trashed: bool,
    is_archived: bool,
    is_locked: bool,
) -> bool {
    let supported_kind = match (kind, provider) {
        (MediaKind::Photo, _) => true,
        (MediaKind::Video, ProviderKind::Google) => true,
        (MediaKind::Video, ProviderKind::Amazon) | (MediaKind::Other, _) => false,
    };
    supported_kind && !is_trashed && !is_archived && !is_locked
}

impl MediaRecord {
    /// [`is_slideshow_eligible`] applied to this record.
    #[cfg(test)]
    #[must_use]
    pub fn is_slideshow_eligible(&self) -> bool {
        is_slideshow_eligible(
            self.kind,
            self.provider,
            self.is_trashed,
            self.is_archived,
            self.is_locked,
        )
    }
}

fn record_from_row(row: &sqlx::sqlite::SqliteRow) -> AppResult<MediaRecord> {
    let id: i64 = row.try_get("id")?;
    let provider_raw: String = row.try_get("provider")?;
    let provider = ProviderKind::parse(&provider_raw).ok_or_else(|| {
        AppError::Internal(format!(
            "unknown provider {provider_raw:?} on media item {id}"
        ))
    })?;
    let kind_raw: String = row.try_get("kind")?;
    let kind = MediaKind::parse(&kind_raw).ok_or_else(|| {
        AppError::Internal(format!(
            "unknown media kind {kind_raw:?} on media item {id}"
        ))
    })?;
    Ok(MediaRecord {
        id,
        account_id: row.try_get("account_id")?,
        provider,
        provider_key: row.try_get("provider_key")?,
        dedup_key: row.try_get("dedup_key")?,
        kind,
        width: row.try_get("width")?,
        height: row.try_get("height")?,
        content_version: row.try_get("content_version")?,
        taken_at: row.try_get("taken_at")?,
        tz_offset: row.try_get("tz_offset")?,
        location_name: row.try_get("location_name")?,
        is_trashed: row.try_get::<i64, _>("is_trashed")? != 0,
        is_archived: row.try_get::<i64, _>("is_archived")? != 0,
        is_locked: row.try_get::<i64, _>("is_locked")? != 0,
    })
}

async fn media_for_device_exec<'e, E>(
    executor: E,
    device_id: DeviceId,
    ids: &[i64],
) -> AppResult<Vec<MediaRecord>>
where
    E: SqliteExecutor<'e>,
{
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
        "SELECT m.id, m.account_id, m.provider, m.provider_key, m.dedup_key, m.kind, \
                m.width, m.height, m.content_version, m.taken_at, m.tz_offset, \
                m.location_name, m.is_trashed, m.is_archived, m.is_locked \
         FROM media_items m \
         INNER JOIN device_accounts da \
             ON da.account_id = m.account_id AND da.device_id = ",
    );
    qb.push_bind(device_id.get());
    qb.push(" WHERE ");
    qb.push(slideshow_eligible_sql!());
    qb.push(" AND m.id IN (");
    let mut separated = qb.separated(", ");
    for &id in ids {
        separated.push_bind(id);
    }
    separated.push_unseparated(")");
    let rows = qb.build().fetch_all(executor).await?;
    rows.iter().map(record_from_row).collect()
}

async fn list_eligible_media_ids_scoped_exec<'e, E>(
    executor: E,
    device_id: i64,
    album: Option<&super::albums::AlbumRecord>,
) -> AppResult<Vec<i64>>
where
    E: SqliteExecutor<'e>,
{
    let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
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
                 ON da.account_id = m.account_id AND da.device_id = ",
    );
    qb.push_bind(device_id);
    qb.push(" WHERE ");
    qb.push(slideshow_eligible_sql!());
    if let Some(album) = album {
        qb.push(" AND m.account_id = ");
        qb.push_bind(album.account_id);
        qb.push(" AND m.collection_key = ");
        qb.push_bind(album.provider_key.as_str());
    }
    qb.push(" ) SELECT id FROM ranked WHERE rn = 1");
    let ids: Vec<i64> = qb.build_query_scalar().fetch_all(executor).await?;
    Ok(ids)
}

async fn library_generation_exec<'e, E>(executor: E) -> AppResult<i64>
where
    E: SqliteExecutor<'e>,
{
    let generation: i64 =
        sqlx::query_scalar("SELECT generation FROM library_generation WHERE id = 1")
            .fetch_one(executor)
            .await?;
    Ok(generation)
}

impl ReadTx<'_> {
    pub async fn library_generation(&mut self) -> AppResult<i64> {
        library_generation_exec(&mut *self.tx).await
    }

    /// The subset of `ids` that `device_id` may be served, in no particular order.
    pub async fn media_by_ids_for_device(
        &mut self,
        device_id: DeviceId,
        ids: &[i64],
    ) -> AppResult<Vec<MediaRecord>> {
        media_for_device_exec(&mut *self.tx, device_id, ids).await
    }

    pub async fn list_eligible_media_ids(&mut self, device_id: i64) -> AppResult<Vec<i64>> {
        list_eligible_media_ids_scoped_exec(&mut *self.tx, device_id, None).await
    }

    pub async fn list_eligible_media_ids_in_album(
        &mut self,
        device_id: i64,
        album: &super::albums::AlbumRecord,
    ) -> AppResult<Vec<i64>> {
        list_eligible_media_ids_scoped_exec(&mut *self.tx, device_id, Some(album)).await
    }
}

impl Db {
    /// Current monotonic library generation (incremented by SQLite triggers
    /// whenever `media_items` eligibility/membership or `device_accounts` change).
    pub async fn library_generation(&self) -> AppResult<i64> {
        library_generation_exec(&self.read_pool).await
    }

    /// The item if `device_id` may be served it: it exists, is
    /// slideshow-eligible and belongs to a linked account. Deduplication is
    /// not applied, so every copy in a group is servable.
    pub async fn media_for_device(
        &self,
        device_id: DeviceId,
        media_id: i64,
    ) -> AppResult<Option<MediaRecord>> {
        Ok(
            media_for_device_exec(&self.read_pool, device_id, &[media_id])
                .await?
                .pop(),
        )
    }

    /// Exact count of eligible deduplicated media visible to `device_id`.
    pub async fn count_eligible_media(&self, device_id: i64) -> AppResult<u64> {
        let generation = self.library_generation().await?;
        if let Some(cached) = self.slideshow_cache.get_count(device_id, generation) {
            return Ok(u64::try_from(cached).unwrap_or(u64::MAX));
        }
        let count: i64 = sqlx::query_scalar(concat!(
            "SELECT COUNT(*) FROM ( \
                 SELECT 1 \
                 FROM media_items m \
                 INNER JOIN device_accounts da \
                     ON da.account_id = m.account_id AND da.device_id = ? \
                 WHERE ",
            slideshow_eligible_sql!(),
            " GROUP BY m.account_id, \
                     CASE WHEN m.dedup_key = '' THEN m.provider_key ELSE m.dedup_key END \
             )",
        ))
        .bind(device_id)
        .fetch_one(&self.read_pool)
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
    async fn eligible_media_dedup_representative_and_filtering() {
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

        // Excluded items: other kind, archived, locked, and unlinked account a2.
        let _other = insert_media(
            &db,
            a1,
            "k_other",
            "DO",
            "other",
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

        let mut tx = db.begin_read().await.expect("begin_read");
        let mut ids = tx.list_eligible_media_ids(device.id).await.expect("list");
        tx.finish().await.expect("finish");
        ids.sort();
        let mut expected = vec![d1_winner, d2_winner, d3_winner];
        expected.sort();
        assert_eq!(ids, expected);
        assert_eq!(db.count_eligible_media(device.id).await.expect("count"), 3);
    }

    #[tokio::test]
    async fn media_record_uses_typed_provider_and_kind_and_rejects_unknown_values() {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let a1 = insert_account(&db, "typed@example.com").await;

        let photo_id = insert_media(
            &db,
            a1,
            "mk-photo",
            "d-photo",
            "photo",
            Some(1920),
            Some(1080),
            3,
            false,
            false,
            false,
        )
        .await;
        let video_id = insert_media(
            &db, a1, "mk-video", "d-video", "video", None, None, 1, false, false, false,
        )
        .await;

        let (device, _tok) = db
            .create_device_direct("TV", &[a1], 1_000)
            .await
            .expect("device");
        let photo = db
            .media_for_device(device.device_id(), photo_id)
            .await
            .expect("get photo")
            .expect("some");
        assert_eq!(photo.provider, ProviderKind::Google);
        assert_eq!(photo.kind, MediaKind::Photo);

        let video = db
            .media_for_device(device.device_id(), video_id)
            .await
            .expect("get video")
            .expect("some");
        assert_eq!(video.provider, ProviderKind::Google);
        assert_eq!(video.kind, MediaKind::Video);

        let media_ref = crate::providers::MediaRef::from(&photo);
        assert_eq!(media_ref.provider, ProviderKind::Google);
        assert_eq!(media_ref.provider_key, "mk-photo");
        assert_eq!(media_ref.content_version, 3);

        // Corrupt provider -> error, no panic.
        sqlx::query("UPDATE media_items SET provider = 'dropbox' WHERE id = ?")
            .bind(photo_id)
            .execute(db.pool())
            .await
            .expect("corrupt provider");
        let err = db
            .media_for_device(device.device_id(), photo_id)
            .await
            .expect_err("unknown provider must fail");
        assert!(
            matches!(err, AppError::Internal(ref msg) if msg.contains("unknown provider")),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn is_slideshow_eligible_matches_sql_filter_across_all_combinations() {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let a1 = insert_account(&db, "matrix@example.com").await;
        let (device, _tok) = db
            .create_device_direct("TV", &[a1], 1_000)
            .await
            .expect("device");

        let mut expected_eligible_ids = Vec::new();
        let mut idx = 0usize;
        for kind in [MediaKind::Photo, MediaKind::Video, MediaKind::Other] {
            for is_trashed in [false, true] {
                for is_archived in [false, true] {
                    for is_locked in [false, true] {
                        idx += 1;
                        let key = format!("mk-{idx}");
                        let dedup = format!("dedup-{idx}");
                        let id = insert_media(
                            &db,
                            a1,
                            &key,
                            &dedup,
                            kind.as_str(),
                            Some(1920),
                            Some(1080),
                            1,
                            is_trashed,
                            is_archived,
                            is_locked,
                        )
                        .await;
                        let rec = db
                            .media_for_device(device.device_id(), id)
                            .await
                            .expect("get media");
                        let should_be_eligible =
                            matches!(kind, MediaKind::Photo | MediaKind::Video)
                                && !is_trashed
                                && !is_archived
                                && !is_locked;
                        assert_eq!(
                            rec.is_some_and(|r| r.is_slideshow_eligible()),
                            should_be_eligible,
                            "mismatch for kind={kind:?} trashed={is_trashed} archived={is_archived} locked={is_locked}",
                        );
                        if should_be_eligible {
                            expected_eligible_ids.push(id);
                        }
                    }
                }
            }
        }

        // An eligible item of an account the device is not linked to stays hidden.
        let a2 = insert_account(&db, "unlinked@example.com").await;
        let foreign = insert_media(
            &db,
            a2,
            "mk-foreign",
            "d-foreign",
            "photo",
            None,
            None,
            1,
            false,
            false,
            false,
        )
        .await;
        let served = db
            .media_for_device(device.device_id(), foreign)
            .await
            .expect("foreign lookup");
        assert_eq!(served, None);

        assert_eq!(expected_eligible_ids.len(), 2);
        let mut tx = db.begin_read().await.expect("begin_read");
        let sql_ids = tx
            .list_eligible_media_ids(device.id)
            .await
            .expect("list eligible");
        tx.finish().await.expect("finish");
        assert_eq!(sql_ids, expected_eligible_ids);
        assert_eq!(
            db.count_eligible_media(device.id)
                .await
                .expect("count eligible"),
            2
        );
    }
}
