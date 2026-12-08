//! Deterministic, stateless per-device slideshow ordering.
//!
//! Order is defined purely by `(shuffle_hash(device.slideshow_seed, media_id), media_id)`
//! over the device's deduplicated eligible photos. There is no server-side
//! mutable cursor: retries are idempotent, concurrent requests cannot race,
//! deleted/trashed items vanish automatically, and `next`/`prev`/`peek` wrap
//! cleanly around the library length.

use std::collections::HashMap;

use crate::db::Db;
use crate::db::albums::AlbumRecord;
use crate::db::devices::Device;
use crate::db::media::MediaRecord;
use crate::error::AppResult;

/// Server-side upper bound on `GET /v1/slideshow/peek?n=...` (PLAN.md).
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
    // Pin a single read transaction snapshot across the id scan and the item
    // lookup so a concurrent sync commit cannot delete or trash `cur_id`
    // between queries and cause a spurious 404.
    let mut tx = db.begin_read().await?;
    let mut ids = match album {
        Some(album) => {
            tx.list_eligible_photo_ids_in_album(device.id, album)
                .await?
        }
        None => tx.list_eligible_photo_ids(device.id).await?,
    };
    let count = ids.len();
    let Some(pos) = next_position(position, count) else {
        tx.finish().await?;
        return Ok(None);
    };

    let prefetch_take = prefetch_count.min(count.saturating_sub(1));
    let mut wanted = Vec::with_capacity(1 + prefetch_take);
    wanted.push(pos);
    for offset in 1..=prefetch_take {
        wanted.push((pos + offset) % count);
    }

    let picked = select_at_positions(&mut ids, device.slideshow_seed, &wanted);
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
    let mut ids = match album {
        Some(album) => {
            tx.list_eligible_photo_ids_in_album(device.id, album)
                .await?
        }
        None => tx.list_eligible_photo_ids(device.id).await?,
    };
    let count = ids.len();
    let Some(pos) = prev_position(position, count) else {
        tx.finish().await?;
        return Ok(None);
    };

    let picked = select_at_positions(&mut ids, device.slideshow_seed, &[pos]);
    let Some(&(cur_pos, cur_id)) = picked.first() else {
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
    let cur_pos_u64 = u64::try_from(cur_pos).unwrap_or(0);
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
    let mut ids = match album {
        Some(album) => {
            tx.list_eligible_photo_ids_in_album(device.id, album)
                .await?
        }
        None => tx.list_eligible_photo_ids(device.id).await?,
    };
    let count = ids.len();
    let total = u64::try_from(count).unwrap_or(u64::MAX);
    let positions = peek_positions(position, n, count);
    if positions.is_empty() {
        tx.finish().await?;
        return Ok((Vec::new(), total));
    }

    let picked = select_at_positions(&mut ids, device.slideshow_seed, &positions);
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
}
