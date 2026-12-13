//! Deterministic, stateless per-device slideshow ordering.
//!
//! Order is defined purely by `(shuffle_hash(device.slideshow_seed, media_id), media_id)`
//! over the device's deduplicated eligible photos. There is no server-side
//! mutable cursor: retries are idempotent, concurrent requests cannot race,
//! deleted/trashed items vanish automatically, and `next`/`prev`/`peek` wrap
//! cleanly around the library length.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::db::albums::{AlbumRecord, AlbumSummary};
use crate::db::devices::Device;
use crate::db::media::MediaRecord;
use crate::db::{Db, ReadTx};
use crate::error::AppResult;

/// Server-side upper bound on `GET /v1/slideshow/peek?n=...` (PLAN.md).
pub const MAX_PEEK: usize = 8;
/// Default `n` for `peek` when omitted.
pub const DEFAULT_PEEK: usize = 3;
/// Number of upcoming items prefetched in the background after `next`.
pub const PREFETCH_LOOKAHEAD: usize = 3;

/// Maximum number of cached ordered id lists (whole-library + per-album across
/// devices) retained in memory at once.
const MAX_CACHED_LISTS: usize = 64;
/// Maximum number of cached per-device album summary lists retained at once.
const MAX_CACHED_ALBUM_LISTS: usize = 64;
/// Soft upper bound on total cached photo IDs (~16 MiB of `i64`s).
const MAX_CACHED_IDS: usize = 2_000_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum SlideshowScope {
    All,
    Album {
        account_id: i64,
        collection_key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    device_id: i64,
    scope: SlideshowScope,
}

struct CacheEntry {
    generation: i64,
    seed: u64,
    /// Eligible photo IDs pre-sorted by `(shuffle_hash(seed, id), id)`.
    ordered_ids: Arc<[i64]>,
    last_used: u64,
}

struct AlbumCacheEntry {
    generation: i64,
    albums: Arc<[AlbumSummary]>,
    last_used: u64,
}

#[derive(Default)]
struct SlideshowCacheInner {
    entries: HashMap<CacheKey, CacheEntry>,
    albums: HashMap<i64, AlbumCacheEntry>,
    total_ids: usize,
    tick: u64,
    max_seen_generation: i64,
    #[cfg(test)]
    hits: u64,
    #[cfg(test)]
    misses: u64,
    #[cfg(test)]
    album_hits: u64,
    #[cfg(test)]
    album_misses: u64,
}

/// Bounded in-memory cache of pre-sorted eligible photo ID lists per
/// `(device_id, scope)`, validated against SQLite's `library_generation`.
///
/// Uses `std::sync::Mutex` with microsecond-short critical sections (never
/// held across `.await`).
#[derive(Default)]
pub(crate) struct SlideshowCache {
    inner: Mutex<SlideshowCacheInner>,
}

impl SlideshowCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, SlideshowCacheInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get(
        &self,
        device_id: i64,
        seed: u64,
        scope: &SlideshowScope,
        generation: i64,
    ) -> Option<Arc<[i64]>> {
        let mut inner = self.lock();
        let key = CacheKey {
            device_id,
            scope: scope.clone(),
        };
        if let Some(entry) = inner.entries.get(&key)
            && entry.generation == generation
            && entry.seed == seed
        {
            let ids = Arc::clone(&entry.ordered_ids);
            inner.tick = inner.tick.saturating_add(1);
            let tick = inner.tick;
            if let Some(entry) = inner.entries.get_mut(&key) {
                entry.last_used = tick;
            }
            #[cfg(test)]
            {
                inner.hits = inner.hits.saturating_add(1);
            }
            return Some(ids);
        }
        #[cfg(test)]
        {
            inner.misses = inner.misses.saturating_add(1);
        }
        None
    }

    /// Return the cached whole-library eligible photo count for `device_id` if
    /// present at `generation`.
    pub(crate) fn get_count(&self, device_id: i64, generation: i64) -> Option<usize> {
        let inner = self.lock();
        let key = CacheKey {
            device_id,
            scope: SlideshowScope::All,
        };
        inner
            .entries
            .get(&key)
            .filter(|entry| entry.generation == generation)
            .map(|entry| entry.ordered_ids.len())
    }

    fn advance_generation(inner: &mut SlideshowCacheInner, generation: i64) {
        if generation > inner.max_seen_generation {
            inner.max_seen_generation = generation;
            let max_gen = inner.max_seen_generation;
            inner.entries.retain(|_, entry| entry.generation >= max_gen);
            inner.albums.retain(|_, entry| entry.generation >= max_gen);
            inner.total_ids = inner.entries.values().map(|e| e.ordered_ids.len()).sum();
        }
    }

    fn insert(
        &self,
        device_id: i64,
        seed: u64,
        scope: SlideshowScope,
        generation: i64,
        ordered_ids: Arc<[i64]>,
    ) {
        let mut inner = self.lock();
        if generation < inner.max_seen_generation {
            return;
        }
        let key = CacheKey { device_id, scope };

        Self::advance_generation(&mut inner, generation);

        if let Some(old) = inner.entries.remove(&key) {
            inner.total_ids = inner.total_ids.saturating_sub(old.ordered_ids.len());
        }

        let new_len = ordered_ids.len();
        while !inner.entries.is_empty()
            && (inner.entries.len() >= MAX_CACHED_LISTS
                || inner.total_ids.saturating_add(new_len) > MAX_CACHED_IDS)
        {
            let Some(lru_key) = inner
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(evicted) = inner.entries.remove(&lru_key) {
                inner.total_ids = inner.total_ids.saturating_sub(evicted.ordered_ids.len());
            }
        }

        inner.tick = inner.tick.saturating_add(1);
        let last_used = inner.tick;
        inner.total_ids = inner.total_ids.saturating_add(new_len);
        inner.entries.insert(
            key,
            CacheEntry {
                generation,
                seed,
                ordered_ids,
                last_used,
            },
        );
    }

    /// Return the cached album summaries for `device_id` if present at
    /// `generation`.
    pub(crate) fn get_albums(
        &self,
        device_id: i64,
        generation: i64,
    ) -> Option<Arc<[AlbumSummary]>> {
        let mut inner = self.lock();
        if let Some(entry) = inner.albums.get(&device_id)
            && entry.generation == generation
        {
            let albums = Arc::clone(&entry.albums);
            inner.tick = inner.tick.saturating_add(1);
            let tick = inner.tick;
            if let Some(entry) = inner.albums.get_mut(&device_id) {
                entry.last_used = tick;
            }
            #[cfg(test)]
            {
                inner.album_hits = inner.album_hits.saturating_add(1);
            }
            return Some(albums);
        }
        #[cfg(test)]
        {
            inner.album_misses = inner.album_misses.saturating_add(1);
        }
        None
    }

    pub(crate) fn insert_albums(
        &self,
        device_id: i64,
        generation: i64,
        albums: Arc<[AlbumSummary]>,
    ) {
        let mut inner = self.lock();
        if generation < inner.max_seen_generation {
            return;
        }
        Self::advance_generation(&mut inner, generation);

        inner.albums.remove(&device_id);
        while inner.albums.len() >= MAX_CACHED_ALBUM_LISTS {
            let Some(lru_key) = inner
                .albums
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(&k, _)| k)
            else {
                break;
            };
            inner.albums.remove(&lru_key);
        }

        inner.tick = inner.tick.saturating_add(1);
        let last_used = inner.tick;
        inner.albums.insert(
            device_id,
            AlbumCacheEntry {
                generation,
                albums,
                last_used,
            },
        );
    }

    #[cfg(test)]
    fn stats(&self) -> (u64, u64, usize) {
        let inner = self.lock();
        (inner.hits, inner.misses, inner.entries.len())
    }

    #[cfg(test)]
    pub(crate) fn album_stats(&self) -> (u64, u64, usize) {
        let inner = self.lock();
        (inner.album_hits, inner.album_misses, inner.albums.len())
    }
}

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

/// Select the exact `(position, media_id)` pairs in the deterministic shuffle
/// order without sorting the entire library (O(N) via `select_nth_unstable`).
/// Returned pairs preserve the caller's order of `positions`.
pub fn select_at_positions(ids: &mut [i64], seed: u64, positions: &[usize]) -> Vec<(usize, i64)> {
    if ids.is_empty() || positions.is_empty() {
        return Vec::new();
    }

    let mut sorted_unique: Vec<usize> = positions
        .iter()
        .copied()
        .filter(|&p| p < ids.len())
        .collect();
    sorted_unique.sort_unstable();
    sorted_unique.dedup();

    let mut by_pos: HashMap<usize, i64> = HashMap::with_capacity(sorted_unique.len());
    let mut cursor: &mut [i64] = ids;
    let mut base: usize = 0;

    for target in sorted_unique {
        let Some(rel) = target.checked_sub(base) else {
            continue;
        };
        if rel >= cursor.len() {
            break;
        }
        let (_, chosen, right) = cursor.select_nth_unstable_by_key(rel, |&id| order_key(seed, id));
        by_pos.insert(target, *chosen);
        cursor = right;
        base = target.saturating_add(1);
    }

    positions
        .iter()
        .filter_map(|&p| by_pos.get(&p).map(|&id| (p, id)))
        .collect()
}

/// Resolve the pre-sorted eligible photo ID list for `(device, album)` at the
/// WAL snapshot pinned by `tx`.
///
/// Reading `library_generation` inside `tx` guarantees that any cache hit
/// reflects the exact snapshot pinned by `tx`, so subsequent item lookups in
/// `tx` cannot observe torn deletes or trashes.
async fn ordered_eligible_ids(
    db: &Db,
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

    if let Some(cached) =
        db.slideshow_cache
            .get(device.id, device.slideshow_seed, &scope, generation)
    {
        return Ok(cached);
    }

    let mut ids = match album {
        Some(album) => {
            tx.list_eligible_photo_ids_in_album(device.id, album)
                .await?
        }
        None => tx.list_eligible_photo_ids(device.id).await?,
    };
    ids.sort_unstable_by_key(|&id| order_key(device.slideshow_seed, id));
    let ordered: Arc<[i64]> = ids.into();
    db.slideshow_cache.insert(
        device.id,
        device.slideshow_seed,
        scope,
        generation,
        Arc::clone(&ordered),
    );
    Ok(ordered)
}

/// Fetch the next slide for `device`, plus up to `prefetch_count` subsequent
/// items for background cache prefetching. Returns `Ok(None)` if the device
/// has no eligible photos.
pub async fn next_slide(
    db: &Db,
    device: &Device,
    position: Option<u64>,
    prefetch_count: usize,
    album: Option<&AlbumRecord>,
) -> AppResult<Option<NextSlide>> {
    // Pin a single read transaction snapshot across the generation check /
    // id scan and the item lookup so a concurrent sync commit cannot delete or
    // trash `cur_id` between queries and cause a spurious 404.
    let mut tx = db.begin_read().await?;
    let ordered = ordered_eligible_ids(db, &mut tx, device, album).await?;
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
    let records = tx.get_media_items_by_ids(&picked_ids).await?;
    tx.finish().await?;
    let mut by_id: HashMap<i64, MediaRecord> = records
        .into_iter()
        .filter(MediaRecord::is_slideshow_eligible)
        .map(|r| (r.id, r))
        .collect();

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
    device: &Device,
    position: Option<u64>,
    album: Option<&AlbumRecord>,
) -> AppResult<Option<(SlideEntry, u64)>> {
    let mut tx = db.begin_read().await?;
    let ordered = ordered_eligible_ids(db, &mut tx, device, album).await?;
    let count = ordered.len();
    let Some(pos) = prev_position(position, count) else {
        tx.finish().await?;
        return Ok(None);
    };

    let Some(&cur_id) = ordered.get(pos) else {
        tx.finish().await?;
        return Ok(None);
    };
    let item = tx.get_media_item(cur_id).await?;
    tx.finish().await?;
    let Some(item) = item else {
        return Ok(None);
    };
    if !item.is_slideshow_eligible() {
        return Ok(None);
    }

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
    device: &Device,
    position: Option<u64>,
    n: usize,
    album: Option<&AlbumRecord>,
) -> AppResult<(Vec<SlideEntry>, u64)> {
    let mut tx = db.begin_read().await?;
    let ordered = ordered_eligible_ids(db, &mut tx, device, album).await?;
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
    let records = tx.get_media_items_by_ids(&picked_ids).await?;
    tx.finish().await?;
    let by_id: HashMap<i64, MediaRecord> = records
        .into_iter()
        .filter(MediaRecord::is_slideshow_eligible)
        .map(|r| (r.id, r))
        .collect();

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
    fn select_at_positions_matches_full_sort_across_seeds_and_wrap() {
        for seed in [0u64, 1, 42, 0xDEAD_BEEF_CAFE_BABE, u64::MAX] {
            for len in [1usize, 2, 3, 7, 25, 100] {
                let base: Vec<i64> = (1..=i64::try_from(len).unwrap()).collect();
                let mut sorted = base.clone();
                sorted.sort_by_key(|&id| order_key(seed, id));

                // Check single positions and wrapped windows.
                for start in [0, len / 2, len.saturating_sub(1)] {
                    let window: Vec<usize> = (0..5.min(len)).map(|i| (start + i) % len).collect();
                    let mut work = base.clone();
                    let got = select_at_positions(&mut work, seed, &window);
                    let expected: Vec<(usize, i64)> =
                        window.iter().map(|&p| (p, sorted[p])).collect();
                    assert_eq!(got, expected, "seed={seed} len={len} start={start}");
                }
            }
        }
    }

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
            let next = next_slide(&reader_db, &device, Some(pos), PREFETCH_LOOKAHEAD, None)
                .await
                .expect("next_slide")
                .expect("non-empty library must never yield None");
            assert!(next.total >= 10);
            assert!(next.current.item.is_slideshow_eligible());
            assert_eq!(next.prefetch.len(), PREFETCH_LOOKAHEAD);

            let (prev_entry, prev_total) = prev_slide(&reader_db, &device, Some(pos), None)
                .await
                .expect("prev_slide")
                .expect("non-empty library must never yield None");
            assert!(prev_total >= 10);
            assert!(prev_entry.item.is_slideshow_eligible());

            let (peek_entries, peek_total) = peek_slides(&reader_db, &device, Some(pos), 4, None)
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

        // First call populates whole-library cache (1 miss, 0 hits).
        let first = next_slide(&db, &device, None, PREFETCH_LOOKAHEAD, None)
            .await
            .expect("next 1")
            .expect("some");
        assert_eq!(first.total, 5);
        assert_eq!(db.slideshow_cache.stats(), (0, 1, 1));

        // Subsequent next/prev/peek hit the cache without rescanning.
        let second = next_slide(&db, &device, Some(0), PREFETCH_LOOKAHEAD, None)
            .await
            .expect("next 2")
            .expect("some");
        assert_eq!(second.total, 5);
        let (_prev, prev_total) = prev_slide(&db, &device, Some(1), None)
            .await
            .expect("prev")
            .expect("some");
        assert_eq!(prev_total, 5);
        let (peeked, peek_total) = peek_slides(&db, &device, Some(0), 3, None)
            .await
            .expect("peek");
        assert_eq!(peek_total, 5);
        assert_eq!(peeked.len(), 3);
        assert_eq!(db.slideshow_cache.stats(), (3, 1, 1));
        assert_eq!(db.count_eligible_photos(device.id).await.expect("count"), 5);

        // Album-scoped navigation caches separately.
        let album = db
            .get_album_for_device(crate::db::DeviceId(device.id), crate::db::AlbumId(album_id))
            .await
            .expect("get album")
            .expect("album");
        let alb_first = next_slide(&db, &device, None, 1, Some(&album))
            .await
            .expect("album next 1")
            .expect("some");
        assert_eq!(alb_first.total, 2);
        let alb_second = next_slide(&db, &device, Some(0), 1, Some(&album))
            .await
            .expect("album next 2")
            .expect("some");
        assert_eq!(alb_second.total, 2);
        assert_eq!(db.slideshow_cache.stats(), (4, 2, 2));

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
        let _ = next_slide(&db, &device, Some(1), 1, None)
            .await
            .expect("still cached")
            .expect("some");
        assert_eq!(db.slideshow_cache.stats(), (5, 2, 2));

        // Trashing a photo bumps generation and invalidates the cache.
        sqlx::query(
            "UPDATE media_items SET is_trashed = 1 WHERE account_id = ? AND provider_key = 'k-4'",
        )
        .bind(acct1)
        .execute(db.pool())
        .await
        .expect("trash");
        assert!(db.library_generation().await.expect("gen trashed") > gen_before);
        let after_trash = next_slide(&db, &device, None, 1, None)
            .await
            .expect("after trash")
            .expect("some");
        assert_eq!(after_trash.total, 4);
        assert_eq!(db.count_eligible_photos(device.id).await.expect("count"), 4);

        // Linking a second account to the device bumps generation and exposes acct2's photo.
        db.link_device_accounts(device.id, &[acct2])
            .await
            .expect("link acct2");
        let after_link = next_slide(&db, &device, None, 1, None)
            .await
            .expect("after link")
            .expect("some");
        assert_eq!(after_link.total, 5);
        assert_eq!(db.count_eligible_photos(device.id).await.expect("count"), 5);
    }

    #[test]
    fn slideshow_cache_enforces_lru_bounds_and_generation_monotonicity() {
        let cache = SlideshowCache::new();
        for device_id in 1..=i64::try_from(MAX_CACHED_LISTS + 5).unwrap() {
            cache.insert(
                device_id,
                42,
                SlideshowScope::All,
                10,
                Arc::from([device_id]),
            );
        }
        let (_, _, len) = cache.stats();
        assert_eq!(len, MAX_CACHED_LISTS);
        // Oldest devices (1..=5) were evicted; newest device is retained.
        assert!(cache.get(1, 42, &SlideshowScope::All, 10).is_none());
        assert!(
            cache
                .get(
                    i64::try_from(MAX_CACHED_LISTS + 5).unwrap(),
                    42,
                    &SlideshowScope::All,
                    10,
                )
                .is_some()
        );

        // Inserting a newer generation prunes older-generation entries.
        cache.insert(999, 42, SlideshowScope::All, 11, Arc::from([1, 2, 3]));
        let (_, _, len_after_prune) = cache.stats();
        assert_eq!(len_after_prune, 1);

        // A late-arriving older generation must never overwrite or pollute the cache.
        cache.insert(1, 42, SlideshowScope::All, 10, Arc::from([1]));
        assert!(cache.get(1, 42, &SlideshowScope::All, 10).is_none());
        assert!(cache.get(999, 42, &SlideshowScope::All, 11).is_some());
    }
}
