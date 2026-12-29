//! Deterministic, stateless per-device slideshow ordering.
//!
//! Order is defined purely by `(shuffle_hash(device.slideshow_seed, media_id), media_id)`
//! over the device's deduplicated eligible media. There is no server-side
//! mutable cursor: retries are idempotent, concurrent requests cannot race,
//! deleted/trashed items vanish automatically, and `next`/`prev`/`peek` wrap
//! cleanly around the library length.

mod cache;

use std::collections::HashMap;
use std::sync::Arc;

pub(crate) use cache::SlideshowCache;
use cache::SlideshowScope;

use crate::db::albums::{AlbumRecord, AlbumSummary};
use crate::db::devices::Device;
use crate::db::media::MediaRecord;
use crate::db::{Db, ReadTx};
use crate::error::AppResult;

/// Server-side upper bound on `GET /v1/slideshow/peek?n=...`.
pub const MAX_PEEK: usize = 8;
/// Default `n` for `peek` when omitted.
pub const DEFAULT_PEEK: usize = 3;
/// Number of upcoming items prefetched in the background after `next`.
pub const PREFETCH_LOOKAHEAD: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlideEntry {
    pub position: u64,
    pub item: MediaRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextSlide {
    pub current: SlideEntry,
    pub total: u64,
    /// Up to `PREFETCH_LOOKAHEAD` subsequent unique items for background cache warm-up.
    pub prefetch: Vec<MediaRecord>,
}

/// Deterministic 64-bit mixing hash (Stafford Mix13 / SplitMix64 finalizer).
/// Uniform across sequential `media_id` values and stable across runs/platforms.
pub fn shuffle_hash(seed: u64, media_id: i64) -> u64 {
    let id_bits = media_id.cast_unsigned();
    let mut x = seed
        .wrapping_add(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(id_bits.wrapping_mul(0xBF58_476D_1CE4_E5B9));
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
fn order_key(seed: u64, media_id: i64) -> (u64, i64) {
    (shuffle_hash(seed, media_id), media_id)
}

/// Compute the target index for `next`:
/// - `None` starts at `0`.
/// - `Some(pos)` advances to `pos + 1`, wrapping to `0` once `pos + 1 >= count`.
pub fn next_position(current: Option<u64>, count: usize) -> Option<usize> {
    if count == 0 {
        return None;
    }
    match current {
        None => Some(0),
        Some(pos) => {
            let candidate = pos.saturating_add(1);
            match usize::try_from(candidate) {
                Ok(idx) if idx < count => Some(idx),
                _ => Some(0),
            }
        }
    }
}

/// Compute the target index for `prev`:
/// - `None` or `Some(0)` wraps backwards to `count - 1`.
/// - `Some(pos)` with `pos >= count` (e.g. library shrank) clamps to `count - 1`.
/// - Otherwise returns `pos - 1`.
pub fn prev_position(current: Option<u64>, count: usize) -> Option<usize> {
    if count == 0 {
        return None;
    }
    let last = count - 1;
    match current {
        None | Some(0) => Some(last),
        Some(pos) => match usize::try_from(pos) {
            Ok(idx) if idx < count => Some(idx - 1),
            _ => Some(last),
        },
    }
}

/// Compute up to `min(n, MAX_PEEK, count)` wrapped positions starting at
/// `next_position(current, count)`.
pub fn peek_positions(current: Option<u64>, n: usize, count: usize) -> Vec<usize> {
    let take = n.min(MAX_PEEK).min(count);
    if take == 0 {
        return Vec::new();
    }
    let Some(start) = next_position(current, count) else {
        return Vec::new();
    };
    (0..take).map(|offset| (start + offset) % count).collect()
}

/// Resolve the pre-sorted eligible photo ID list for `(device, album)` at the
/// WAL snapshot pinned by `tx`.
///
/// Reading `library_generation` inside `tx` guarantees that any cache hit
/// reflects the exact snapshot pinned by `tx`, so subsequent item lookups in
/// `tx` cannot observe torn deletes or trashes.
async fn ordered_eligible_ids(
    cache: &SlideshowCache,
    tx: &mut ReadTx<'_>,
    device: &Device,
    album: Option<&AlbumRecord>,
) -> AppResult<Arc<[i64]>> {
    let generation = tx.library_generation().await?;
    let scope = match album {
        Some(album) => SlideshowScope::Album {
            account_id: album.account_id,
            collection_key: album.provider_key.clone(),
        },
        None => SlideshowScope::All,
    };

    if let Some(cached) = cache.ordered_ids(device.id, device.slideshow_seed, &scope, generation) {
        return Ok(cached);
    }

    let mut ids = match album {
        Some(album) => {
            tx.list_eligible_media_ids_in_album(device.id, album)
                .await?
        }
        None => tx.list_eligible_media_ids(device.id).await?,
    };
    ids.sort_unstable_by_key(|&id| order_key(device.slideshow_seed, id));
    let ordered: Arc<[i64]> = ids.into();
    cache.insert_ordered_ids(
        device.id,
        device.slideshow_seed,
        scope,
        generation,
        Arc::clone(&ordered),
    );
    Ok(ordered)
}

/// Count of eligible deduplicated media visible to `device_id`, answered from
/// the cached slideshow order when that is current.
pub async fn eligible_count(db: &Db, cache: &SlideshowCache, device_id: i64) -> AppResult<u64> {
    let generation = db.library_generation().await?;
    match cache.library_len(device_id, generation) {
        Some(len) => Ok(u64::try_from(len).unwrap_or(u64::MAX)),
        None => db.count_eligible_media(device_id).await,
    }
}

/// List all albums visible to `device_id` that have at least one eligible
/// slideshow photo (see [`ReadTx::list_albums_for_device`]), cached per
/// library generation.
pub async fn list_albums(
    db: &Db,
    cache: &SlideshowCache,
    device_id: i64,
) -> AppResult<Vec<AlbumSummary>> {
    let fast_gen = db.library_generation().await?;
    if let Some(cached) = cache.albums(device_id, fast_gen) {
        return Ok(cached.to_vec());
    }

    // A miss pins a single WAL read snapshot so the generation and the
    // window-sort query reflect the exact same state.
    let mut tx = db.begin_read().await?;
    let generation = tx.library_generation().await?;
    if generation != fast_gen
        && let Some(cached) = cache.albums(device_id, generation)
    {
        tx.finish().await?;
        return Ok(cached.to_vec());
    }
    let summaries = tx.list_albums_for_device(device_id).await?;
    tx.finish().await?;

    cache.insert_albums(device_id, generation, summaries.clone().into());
    Ok(summaries)
}

/// Fetch the next slide for `device`, plus up to `prefetch_count` subsequent
/// items for background cache prefetching. Returns `Ok(None)` if the device
/// has no eligible photos.
pub async fn next_slide(
    db: &Db,
    cache: &SlideshowCache,
    device: &Device,
    position: Option<u64>,
    prefetch_count: usize,
    album: Option<&AlbumRecord>,
) -> AppResult<Option<NextSlide>> {
    // Pin a single read transaction snapshot across the generation check /
    // id scan and the item lookup so a concurrent sync commit cannot delete or
    // trash `cur_id` between queries and cause a spurious 404.
    let mut tx = db.begin_read().await?;
    let ordered = ordered_eligible_ids(cache, &mut tx, device, album).await?;
    let count = ordered.len();
    let Some(pos) = next_position(position, count) else {
        tx.finish().await?;
        return Ok(None);
    };

    let prefetch_take = prefetch_count.min(count.saturating_sub(1));
    let mut picked = Vec::with_capacity(1 + prefetch_take);
    for offset in 0..=prefetch_take {
        let idx = (pos + offset) % count;
        if let Some(&id) = ordered.get(idx) {
            picked.push((idx, id));
        }
    }
    let picked_ids: Vec<i64> = picked.iter().map(|&(_, id)| id).collect();
    let records = tx.media_by_ids_for_device(device.id, &picked_ids).await?;
    tx.finish().await?;
    let mut by_id: HashMap<i64, MediaRecord> = records.into_iter().map(|r| (r.id, r)).collect();

    let mut picked_iter = picked.into_iter();
    let Some((cur_pos, cur_id)) = picked_iter.next() else {
        return Ok(None);
    };
    let Some(cur_item) = by_id.remove(&cur_id) else {
        return Ok(None);
    };

    let mut prefetch = Vec::with_capacity(prefetch_take);
    for (_, id) in picked_iter {
        if let Some(rec) = by_id.remove(&id) {
            prefetch.push(rec);
        }
    }

    let total = u64::try_from(count).unwrap_or(u64::MAX);
    let cur_pos_u64 = u64::try_from(cur_pos).unwrap_or(0);
    Ok(Some(NextSlide {
        current: SlideEntry {
            position: cur_pos_u64,
            item: cur_item,
        },
        total,
        prefetch,
    }))
}

/// Fetch the previous slide for `device`. Returns `Ok(None)` if empty.
pub async fn prev_slide(
    db: &Db,
    cache: &SlideshowCache,
    device: &Device,
    position: Option<u64>,
    album: Option<&AlbumRecord>,
) -> AppResult<Option<(SlideEntry, u64)>> {
    let mut tx = db.begin_read().await?;
    let ordered = ordered_eligible_ids(cache, &mut tx, device, album).await?;
    let count = ordered.len();
    let Some(pos) = prev_position(position, count) else {
        tx.finish().await?;
        return Ok(None);
    };

    let Some(&cur_id) = ordered.get(pos) else {
        tx.finish().await?;
        return Ok(None);
    };
    let item = tx
        .media_by_ids_for_device(device.id, &[cur_id])
        .await?
        .pop();
    tx.finish().await?;
    let Some(item) = item else {
        return Ok(None);
    };

    let total = u64::try_from(count).unwrap_or(u64::MAX);
    let cur_pos_u64 = u64::try_from(pos).unwrap_or(0);
    Ok(Some((
        SlideEntry {
            position: cur_pos_u64,
            item,
        },
        total,
    )))
}

/// Peek up to `min(n, MAX_PEEK, total)` upcoming slides without mutating state.
pub async fn peek_slides(
    db: &Db,
    cache: &SlideshowCache,
    device: &Device,
    position: Option<u64>,
    n: usize,
    album: Option<&AlbumRecord>,
) -> AppResult<(Vec<SlideEntry>, u64)> {
    let mut tx = db.begin_read().await?;
    let ordered = ordered_eligible_ids(cache, &mut tx, device, album).await?;
    let count = ordered.len();
    let total = u64::try_from(count).unwrap_or(u64::MAX);
    let positions = peek_positions(position, n, count);
    if positions.is_empty() {
        tx.finish().await?;
        return Ok((Vec::new(), total));
    }

    let picked: Vec<(usize, i64)> = positions
        .into_iter()
        .filter_map(|p| ordered.get(p).map(|&id| (p, id)))
        .collect();
    let picked_ids: Vec<i64> = picked.iter().map(|&(_, id)| id).collect();
    let records = tx.media_by_ids_for_device(device.id, &picked_ids).await?;
    tx.finish().await?;
    let by_id: HashMap<i64, MediaRecord> = records.into_iter().map(|r| (r.id, r)).collect();

    let mut entries = Vec::with_capacity(picked.len());
    for (p, id) in picked {
        if let Some(item) = by_id.get(&id).cloned() {
            entries.push(SlideEntry {
                position: u64::try_from(p).unwrap_or(0),
                item,
            });
        }
    }
    Ok((entries, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn different_seeds_produce_different_orders() {
        let base: Vec<i64> = (1..=30).collect();
        let mut a = base.clone();
        let mut b = base;
        a.sort_by_key(|&id| order_key(111, id));
        b.sort_by_key(|&id| order_key(222, id));
        assert_ne!(a, b);
    }

    #[test]
    fn position_navigation_wraps_and_handles_shrinking_library() {
        // Empty library
        assert_eq!(next_position(None, 0), None);
        assert_eq!(prev_position(None, 0), None);
        assert!(peek_positions(None, 3, 0).is_empty());

        // Single item
        assert_eq!(next_position(None, 1), Some(0));
        assert_eq!(next_position(Some(0), 1), Some(0));
        assert_eq!(prev_position(Some(0), 1), Some(0));
        assert_eq!(peek_positions(Some(0), 3, 1), vec![0]);

        // Normal progression and wrap for count = 5
        assert_eq!(next_position(None, 5), Some(0));
        assert_eq!(next_position(Some(0), 5), Some(1));
        assert_eq!(next_position(Some(4), 5), Some(0));
        assert_eq!(next_position(Some(99), 5), Some(0));

        assert_eq!(prev_position(None, 5), Some(4));
        assert_eq!(prev_position(Some(0), 5), Some(4));
        assert_eq!(prev_position(Some(3), 5), Some(2));
        assert_eq!(prev_position(Some(99), 5), Some(4));

        // Peek caps at MAX_PEEK and wraps
        assert_eq!(peek_positions(None, 3, 5), vec![0, 1, 2]);
        assert_eq!(peek_positions(Some(3), 3, 5), vec![4, 0, 1]);
        assert_eq!(peek_positions(Some(0), 99, 12).len(), MAX_PEEK);
        assert_eq!(peek_positions(Some(0), 0, 5), Vec::<usize>::new());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slideshow_navigation_never_tears_under_concurrent_deletes_and_trashes() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).expect("rng");
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("lumen-slideshow-snap-{hex}"));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                drop(std::fs::remove_dir_all(&self.0));
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let db_path = dir.join("lumen.db");

        let cache = SlideshowCache::default();
        let reader_db = Db::open(&db_path).await.expect("open reader");
        reader_db.migrate().await.expect("migrate");
        let writer_db = Db::open(&db_path).await.expect("open writer");

        let acct_id = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'slide@example.com', 0)",
        )
        .execute(writer_db.pool())
        .await
        .expect("account")
        .last_insert_rowid();
        let (device, _tok) = writer_db
            .create_device_direct_with_seed("TV", &[acct_id], 1_000, 42)
            .await
            .expect("device");

        // Seed 10 permanent photos + 10 churned photos that the concurrent writer
        // repeatedly trashes/restores and deletes/re-inserts.
        for i in 0..20 {
            sqlx::query(
                "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind) \
                 VALUES (?, 'google', ?, ?, 'photo')",
            )
            .bind(acct_id)
            .bind(format!("k-{i}"))
            .bind(format!("d-{i}"))
            .execute(writer_db.pool())
            .await
            .expect("seed photo");
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_writer = Arc::clone(&stop);
        let writer = tokio::spawn(async move {
            let mut round = 0u64;
            while !stop_writer.load(Ordering::Relaxed) {
                let trash = i64::from(round.is_multiple_of(2));
                sqlx::query(
                    "UPDATE media_items SET is_trashed = ? \
                     WHERE account_id = ? AND provider_key IN ('k-10','k-11','k-12','k-13','k-14')",
                )
                .bind(trash)
                .bind(acct_id)
                .execute(writer_db.pool())
                .await
                .expect("toggle trash");

                if round.is_multiple_of(2) {
                    sqlx::query(
                        "DELETE FROM media_items \
                         WHERE account_id = ? AND provider_key IN ('k-15','k-16','k-17','k-18','k-19')",
                    )
                    .bind(acct_id)
                    .execute(writer_db.pool())
                    .await
                    .expect("delete churn");
                } else {
                    for i in 15..20 {
                        sqlx::query(
                            "INSERT OR IGNORE INTO media_items \
                             (account_id, provider, provider_key, dedup_key, kind) \
                             VALUES (?, 'google', ?, ?, 'photo')",
                        )
                        .bind(acct_id)
                        .bind(format!("k-{i}"))
                        .bind(format!("d-{i}"))
                        .execute(writer_db.pool())
                        .await
                        .expect("reinsert churn");
                    }
                }
                round += 1;
            }
            writer_db.close().await;
        });

        // At least 10 photos are always eligible; snapshot-consistent navigation
        // must never return None or a truncated peek list.
        for pos in 0..40u64 {
            let next = next_slide(
                &reader_db,
                &cache,
                &device,
                Some(pos),
                PREFETCH_LOOKAHEAD,
                None,
            )
            .await
            .expect("next_slide")
            .expect("non-empty library must never yield None");
            assert!(next.total >= 10);
            assert!(next.current.item.is_slideshow_eligible());
            assert_eq!(next.prefetch.len(), PREFETCH_LOOKAHEAD);

            let (prev_entry, prev_total) = prev_slide(&reader_db, &cache, &device, Some(pos), None)
                .await
                .expect("prev_slide")
                .expect("non-empty library must never yield None");
            assert!(prev_total >= 10);
            assert!(prev_entry.item.is_slideshow_eligible());

            let (peek_entries, peek_total) =
                peek_slides(&reader_db, &cache, &device, Some(pos), 4, None)
                    .await
                    .expect("peek_slides");
            assert!(peek_total >= 10);
            assert_eq!(peek_entries.len(), 4);
        }

        stop.store(true, Ordering::Relaxed);
        writer.await.expect("writer join");
        reader_db.close().await;
    }

    #[tokio::test]
    async fn slideshow_cache_hits_across_navigation_and_invalidates_on_mutations() {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");

        let acct1 = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'c1@example.com', 0)",
        )
        .execute(db.pool())
        .await
        .expect("acct1")
        .last_insert_rowid();
        let acct2 = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'c2@example.com', 0)",
        )
        .execute(db.pool())
        .await
        .expect("acct2")
        .last_insert_rowid();

        let (device, _tok) = db
            .create_device_direct_with_seed("Living Room", &[acct1], 1_000, 77)
            .await
            .expect("device");

        let album_id = sqlx::query(
            "INSERT INTO albums (account_id, provider_key, title, item_count, collection_type, \
                                 sync_generation, created_at, updated_at) \
             VALUES (?, 'ALB1', 'Trips', 2, 1, 1, 0, 0)",
        )
        .bind(acct1)
        .execute(db.pool())
        .await
        .expect("album")
        .last_insert_rowid();

        for i in 0..5 {
            let coll = if i < 2 { Some("ALB1") } else { None };
            sqlx::query(
                "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind, collection_key) \
                 VALUES (?, 'google', ?, ?, 'photo', ?)",
            )
            .bind(acct1)
            .bind(format!("k-{i}"))
            .bind(format!("d-{i}"))
            .bind(coll)
            .execute(db.pool())
            .await
            .expect("insert photo");
        }
        sqlx::query(
            "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind) \
             VALUES (?, 'google', 'a2-k0', 'a2-d0', 'photo')",
        )
        .bind(acct2)
        .execute(db.pool())
        .await
        .expect("insert acct2 photo");

        let cache = SlideshowCache::default();
        // A hit leaves the stored allocation in place; a miss replaces it.
        let cached_all = async || {
            let generation = db.library_generation().await.expect("generation");
            cache
                .ordered_ids(device.id, 77, &SlideshowScope::All, generation)
                .expect("cached")
        };

        // First call populates whole-library cache.
        let first = next_slide(&db, &cache, &device, None, PREFETCH_LOOKAHEAD, None)
            .await
            .expect("next 1")
            .expect("some");
        assert_eq!(first.total, 5);
        assert_eq!(cache.list_count(), 1);
        let populated = cached_all().await;

        // Subsequent next/prev/peek hit the cache without rescanning.
        let second = next_slide(&db, &cache, &device, Some(0), PREFETCH_LOOKAHEAD, None)
            .await
            .expect("next 2")
            .expect("some");
        assert_eq!(second.total, 5);
        let (_prev, prev_total) = prev_slide(&db, &cache, &device, Some(1), None)
            .await
            .expect("prev")
            .expect("some");
        assert_eq!(prev_total, 5);
        let (peeked, peek_total) = peek_slides(&db, &cache, &device, Some(0), 3, None)
            .await
            .expect("peek");
        assert_eq!(peek_total, 5);
        assert_eq!(peeked.len(), 3);
        assert!(Arc::ptr_eq(&populated, &cached_all().await));
        let count = eligible_count(&db, &cache, device.id);
        assert_eq!(count.await.expect("count"), 5);

        // Album-scoped navigation caches separately.
        let album = db
            .get_album_for_device(device.id, album_id)
            .await
            .expect("get album")
            .expect("album");
        let alb_first = next_slide(&db, &cache, &device, None, 1, Some(&album))
            .await
            .expect("album next 1")
            .expect("some");
        assert_eq!(alb_first.total, 2);
        let alb_second = next_slide(&db, &cache, &device, Some(0), 1, Some(&album))
            .await
            .expect("album next 2")
            .expect("some");
        assert_eq!(alb_second.total, 2);
        assert_eq!(cache.list_count(), 2);

        // Album summaries are cached until the library generation moves.
        let albums = list_albums(&db, &cache, device.id).await.expect("albums");
        assert_eq!(albums[0].album.title.as_deref(), Some("Trips"));
        let cached_albums = async || {
            let generation = db.library_generation().await.expect("generation");
            cache.albums(device.id, generation).expect("cached albums")
        };
        let populated_albums = cached_albums().await;
        sqlx::query("UPDATE albums SET sync_generation = 2, updated_at = 999 WHERE id = ?")
            .bind(album_id)
            .execute(db.pool())
            .await
            .expect("touch sync_generation");
        assert_eq!(
            list_albums(&db, &cache, device.id).await.expect("albums"),
            albums
        );
        assert!(Arc::ptr_eq(&populated_albums, &cached_albums().await));
        sqlx::query("UPDATE albums SET title = 'Kyoto' WHERE id = ?")
            .bind(album_id)
            .execute(db.pool())
            .await
            .expect("rename album");
        let renamed = list_albums(&db, &cache, device.id).await.expect("albums");
        assert_eq!(renamed[0].album.title.as_deref(), Some("Kyoto"));
        let populated = next_slide(&db, &cache, &device, Some(1), 1, None)
            .await
            .expect("repopulate")
            .expect("some");
        assert_eq!(populated.total, 5);
        let populated = cached_all().await;

        // Non-eligibility update (e.g., unchanged resync bumping updated_at/sync_generation)
        // must NOT bump library_generation or invalidate the cache.
        let gen_before = db.library_generation().await.expect("gen before");
        sqlx::query(
            "UPDATE media_items SET updated_at = 9999, sync_generation = 42 WHERE account_id = ?",
        )
        .bind(acct1)
        .execute(db.pool())
        .await
        .expect("non-eligibility update");
        assert_eq!(
            db.library_generation().await.expect("gen after"),
            gen_before
        );
        let _ = next_slide(&db, &cache, &device, Some(1), 1, None)
            .await
            .expect("still cached")
            .expect("some");
        assert!(Arc::ptr_eq(&populated, &cached_all().await));

        // Trashing a photo bumps generation and invalidates the cache.
        sqlx::query(
            "UPDATE media_items SET is_trashed = 1 WHERE account_id = ? AND provider_key = 'k-4'",
        )
        .bind(acct1)
        .execute(db.pool())
        .await
        .expect("trash");
        assert!(db.library_generation().await.expect("gen trashed") > gen_before);
        let after_trash = next_slide(&db, &cache, &device, None, 1, None)
            .await
            .expect("after trash")
            .expect("some");
        assert_eq!(after_trash.total, 4);
        let count = eligible_count(&db, &cache, device.id);
        assert_eq!(count.await.expect("count"), 4);

        // Linking a second account to the device bumps generation and exposes acct2's photo.
        db.link_device_accounts(device.id, &[acct2])
            .await
            .expect("link acct2");
        let after_link = next_slide(&db, &cache, &device, None, 1, None)
            .await
            .expect("after link")
            .expect("some");
        assert_eq!(after_link.total, 5);
        let count = eligible_count(&db, &cache, device.id);
        assert_eq!(count.await.expect("count"), 5);
    }
}
