//! Garbage collection: expiry, LRU eviction, and orphan/temp reaping.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use crate::config::CacheConfig;
use crate::crypto::is_sha256_hex;
use crate::db::Db;
use crate::db::cache::CacheEntry;
use crate::db::sync::PurgedCacheFile;
use crate::error::{AppError, AppResult};

use super::TMP_DIR_NAME;
use super::inner::InFlightMap;
use super::lock::CacheLock;
use super::paths::{resolve_entry_path, secs_to_ms};
use super::types::Clock;

/// Minimum filesystem modification age before offline `lumen cache gc` will
/// reap an orphan or `.tmp` file (defense-in-depth alongside [`CacheLock`] in
/// case advisory locks are unsupported on the filesystem).
pub const OFFLINE_ORPHAN_GRACE: Duration = Duration::from_secs(3600);

/// Summary returned by [`crate::cache::PassThroughCache::gc`] and [`gc_offline`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GcReport {
    pub expired_removed: usize,
    pub ineligible_removed: usize,
    pub missing_file_removed: usize,
    pub lru_evicted: usize,
    pub orphans_removed: usize,
    pub bytes_freed: u64,
    pub bytes_remaining: u64,
}

/// Best-effort unlink of disk files whose `cache_entries` rows were purged
/// during a sync page commit (deleted, swept, trashed, archived, or locked).
/// Returns the number of files removed from disk.
pub async fn purge_cache_files(cache_dir: &Path, purged: &[PurgedCacheFile]) -> usize {
    let mut removed = 0usize;
    for file in purged {
        match resolve_entry_path(cache_dir, &file.path) {
            Ok(full_path) => {
                if remove_file_if_exists(&full_path).await {
                    removed += 1;
                }
            }
            Err(err) => {
                tracing::warn!(
                    path = %file.path,
                    error = %err,
                    "skipping unsafe purged cache file path"
                );
            }
        }
    }
    removed
}

/// Run cache garbage collection without constructing an origin (used by
/// `lumen cache gc` CLI).
///
/// Acquires an exclusive advisory lock on `<cache_dir>/.lumen-cache.lock`
/// (creating `cache_dir` if needed and refusing to race a running `lumen serve`)
/// and only reaps orphan/temp files whose modification time is older than
/// [`OFFLINE_ORPHAN_GRACE`].
pub async fn gc_offline(
    db: &Db,
    cache_dir: &Path,
    config: &CacheConfig,
    clock: &dyn Clock,
) -> AppResult<GcReport> {
    let lock_dir = cache_dir.to_path_buf();
    let lock = tokio::task::spawn_blocking(move || CacheLock::try_exclusive(&lock_dir))
        .await
        .map_err(|e| AppError::Internal(format!("cache lock task failed: {e}")))??;

    let empty = HashSet::new();
    let report = gc_impl(
        db,
        cache_dir,
        config,
        clock,
        &empty,
        None,
        Some(OFFLINE_ORPHAN_GRACE),
    )
    .await?;
    drop(lock);
    Ok(report)
}

pub(super) async fn gc_impl(
    db: &Db,
    cache_dir: &Path,
    config: &CacheConfig,
    clock: &dyn Clock,
    active_keys: &HashSet<String>,
    in_flight: Option<&InFlightMap>,
    orphan_min_age: Option<Duration>,
) -> AppResult<GcReport> {
    let entries = db.list_cache_entries_lru().await?;
    let ineligible_keys = db.list_ineligible_cache_keys().await?;
    gc_with_snapshot(
        db,
        cache_dir,
        config,
        clock,
        entries,
        &ineligible_keys,
        active_keys,
        in_flight,
        orphan_min_age,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn gc_with_snapshot(
    db: &Db,
    cache_dir: &Path,
    config: &CacheConfig,
    clock: &dyn Clock,
    entries: Vec<CacheEntry>,
    ineligible_keys: &HashSet<String>,
    active_keys: &HashSet<String>,
    in_flight: Option<&InFlightMap>,
    orphan_min_age: Option<Duration>,
) -> AppResult<GcReport> {
    let now = clock.now_ms();
    let max_age_ms = secs_to_ms(config.ttl_secs).saturating_add(secs_to_ms(config.grace_secs));
    let neg_ttl_ms = secs_to_ms(config.neg_ttl_secs);

    let mut report = GcReport::default();
    let mut surviving: Vec<(CacheEntry, PathBuf, u64)> = Vec::new();
    let mut live_paths: HashSet<PathBuf> = HashSet::new();
    let mut total_bytes: u64 = 0;

    // Pass 1: remove expired entries and rows whose file vanished. Every delete
    // re-checks `in_flight` and uses a conditional DELETE so a concurrent
    // refresh can never have its new row or file deleted by a stale snapshot.
    for entry in entries {
        let age_ms = now.saturating_sub(entry.fetched_at);
        let key_busy = active_keys.contains(&entry.key) || is_key_in_flight(in_flight, &entry.key);
        let is_ineligible = ineligible_keys.contains(&entry.key);
        match entry.path.as_deref() {
            None => {
                if (is_ineligible || age_ms >= neg_ttl_ms)
                    && !key_busy
                    && db
                        .delete_cache_entry_if_unchanged(
                            &entry.key,
                            entry.fetched_at,
                            entry.last_access,
                            None,
                        )
                        .await?
                {
                    if is_ineligible {
                        report.ineligible_removed += 1;
                    } else {
                        report.expired_removed += 1;
                    }
                }
            }
            Some(rel_path) => {
                let Ok(full_path) = resolve_entry_path(cache_dir, rel_path) else {
                    if !key_busy {
                        if db
                            .delete_cache_entry_if_unchanged(
                                &entry.key,
                                entry.fetched_at,
                                entry.last_access,
                                Some(rel_path),
                            )
                            .await?
                        {
                            report.missing_file_removed += 1;
                        } else {
                            account_for_current_entry(
                                db,
                                cache_dir,
                                &entry.key,
                                &mut total_bytes,
                                &mut live_paths,
                            )
                            .await?;
                        }
                    }
                    continue;
                };
                if !tokio::fs::try_exists(&full_path).await.unwrap_or(false) {
                    if !key_busy {
                        if db
                            .delete_cache_entry_if_unchanged(
                                &entry.key,
                                entry.fetched_at,
                                entry.last_access,
                                Some(rel_path),
                            )
                            .await?
                        {
                            report.missing_file_removed += 1;
                        } else {
                            account_for_current_entry(
                                db,
                                cache_dir,
                                &entry.key,
                                &mut total_bytes,
                                &mut live_paths,
                            )
                            .await?;
                        }
                    }
                    continue;
                }
                let bytes = u64::try_from(entry.bytes).unwrap_or(0);
                if (is_ineligible || age_ms >= max_age_ms) && !key_busy {
                    if db
                        .delete_cache_entry_if_unchanged(
                            &entry.key,
                            entry.fetched_at,
                            entry.last_access,
                            Some(rel_path),
                        )
                        .await?
                    {
                        remove_file_if_exists(&full_path).await;
                        if is_ineligible {
                            report.ineligible_removed += 1;
                        } else {
                            report.expired_removed += 1;
                        }
                        report.bytes_freed = report.bytes_freed.saturating_add(bytes);
                    } else {
                        account_for_current_entry(
                            db,
                            cache_dir,
                            &entry.key,
                            &mut total_bytes,
                            &mut live_paths,
                        )
                        .await?;
                    }
                } else {
                    total_bytes = total_bytes.saturating_add(bytes);
                    surviving.push((entry, full_path, bytes));
                }
            }
        }
    }

    // Pass 2: LRU-evict surviving entries while over max_bytes.
    live_paths.reserve(surviving.len());
    for (entry, full_path, bytes) in surviving {
        let key_busy = active_keys.contains(&entry.key) || is_key_in_flight(in_flight, &entry.key);
        if total_bytes > config.max_bytes && !key_busy {
            if db
                .delete_cache_entry_if_unchanged(
                    &entry.key,
                    entry.fetched_at,
                    entry.last_access,
                    entry.path.as_deref(),
                )
                .await?
            {
                remove_file_if_exists(&full_path).await;
                total_bytes = total_bytes.saturating_sub(bytes);
                report.lru_evicted += 1;
                report.bytes_freed = report.bytes_freed.saturating_add(bytes);
            } else {
                total_bytes = total_bytes.saturating_sub(bytes);
                account_for_current_entry(
                    db,
                    cache_dir,
                    &entry.key,
                    &mut total_bytes,
                    &mut live_paths,
                )
                .await?;
            }
        } else {
            live_paths.insert(full_path);
        }
    }

    // Pass 3: reap orphan committed files (crash between rename & DB insert,
    // or superseded content-addressed files) and leftover temp files under
    // `<cache_dir>/.tmp`.
    let scan_dir = cache_dir.to_path_buf();
    let disk_files = tokio::task::spawn_blocking(move || scan_cache_files(&scan_dir))
        .await
        .map_err(|e| AppError::Internal(format!("cache gc scan task failed: {e}")))?;

    for candidate in disk_files {
        if live_paths.contains(&candidate.path) {
            continue;
        }
        if let Some(ref k) = candidate.associated_key {
            if active_keys.contains(k) {
                continue;
            }
            if is_key_in_flight(in_flight, k) {
                continue;
            }
            // Re-check DB before unlinking committed-looking files so a
            // download that finished concurrently during GC is never reaped,
            // while superseded content-addressed files for the same key are
            // still recognized as orphans.
            if !candidate.is_temp
                && let Some(entry) = db.get_cache_entry(k).await?
                && let Some(rel) = entry.path.as_deref()
                && resolve_entry_path(cache_dir, rel).ok().as_deref()
                    == Some(candidate.path.as_path())
            {
                continue;
            }
        }
        let meta = match tokio::fs::metadata(&candidate.path).await {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                tracing::warn!(
                    path = %candidate.path.display(),
                    error = %err,
                    "skipping cache orphan candidate after metadata error"
                );
                continue;
            }
        };
        if let Some(min_age) = orphan_min_age
            && !is_older_than_grace(&meta, now, min_age)
        {
            continue;
        }
        let size = meta.len();
        if remove_file_if_exists(&candidate.path).await {
            report.orphans_removed += 1;
            report.bytes_freed = report.bytes_freed.saturating_add(size);
        }
    }

    report.bytes_remaining = total_bytes;
    Ok(report)
}

/// When a conditional delete observes that an entry changed concurrently (e.g.
/// a refresh replaced the row with a new content-addressed path), preserve the
/// refreshed row's byte accounting and protect its file from Pass 3.
async fn account_for_current_entry(
    db: &Db,
    cache_dir: &Path,
    key: &str,
    total_bytes: &mut u64,
    live_paths: &mut HashSet<PathBuf>,
) -> AppResult<()> {
    if let Some(current) = db.get_cache_entry(key).await?
        && let Some(cur_rel) = current.path.as_deref()
        && let Ok(cur_path) = resolve_entry_path(cache_dir, cur_rel)
    {
        *total_bytes = total_bytes.saturating_add(u64::try_from(current.bytes).unwrap_or(0));
        live_paths.insert(cur_path);
    }
    Ok(())
}

fn is_older_than_grace(meta: &std::fs::Metadata, now_ms: i64, min_age: Duration) -> bool {
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let Ok(since_epoch) = modified.duration_since(UNIX_EPOCH) else {
        return true;
    };
    let Ok(mtime_ms) = i64::try_from(since_epoch.as_millis()) else {
        return false;
    };
    if mtime_ms > now_ms {
        return false;
    }
    let min_age_ms = i64::try_from(min_age.as_millis()).unwrap_or(i64::MAX);
    now_ms.saturating_sub(mtime_ms) >= min_age_ms
}

fn is_key_in_flight(in_flight: Option<&InFlightMap>, key: &str) -> bool {
    in_flight
        .and_then(|m| m.lock().ok())
        .is_some_and(|map| map.contains_key(key))
}

pub(super) struct DiskCandidate {
    pub(super) path: PathBuf,
    pub(super) associated_key: Option<String>,
    pub(super) is_temp: bool,
}

pub(super) fn scan_cache_files(cache_dir: &Path) -> Vec<DiskCandidate> {
    let mut out = Vec::new();
    let Ok(top_entries) = std::fs::read_dir(cache_dir) else {
        return out;
    };
    for top in top_entries.flatten() {
        let top_path = top.path();
        let name = top.file_name();
        if name == TMP_DIR_NAME {
            if let Ok(tmps) = std::fs::read_dir(&top_path) {
                for tmp in tmps.flatten() {
                    let p = tmp.path();
                    if p.is_file() {
                        let associated_key = extract_tmp_key(&p);
                        out.push(DiskCandidate {
                            path: p,
                            associated_key,
                            is_temp: true,
                        });
                    }
                }
            }
            continue;
        }
        if !top_path.is_dir() {
            continue;
        }
        let Ok(lvl2) = std::fs::read_dir(&top_path) else {
            continue;
        };
        for sub in lvl2.flatten() {
            let sub_path = sub.path();
            if !sub_path.is_dir() {
                continue;
            }
            let Ok(files) = std::fs::read_dir(&sub_path) else {
                continue;
            };
            for file in files.flatten() {
                let fpath = file.path();
                if fpath.is_file() {
                    let associated_key = extract_committed_key(&fpath);
                    out.push(DiskCandidate {
                        path: fpath,
                        associated_key,
                        is_temp: false,
                    });
                }
            }
        }
    }
    out
}

/// Extract `<key>` from content-addressed `<key>-<etag>.jpg` or legacy `<key>.jpg`.
fn extract_committed_key(path: &Path) -> Option<String> {
    let stem = path.file_stem()?.to_str()?;
    if is_sha256_hex(stem) {
        return Some(stem.to_string());
    }
    let (key, etag) = stem.split_once('-')?;
    (is_sha256_hex(key) && is_sha256_hex(etag)).then(|| key.to_string())
}

/// Extract `<key>` from `tmp-<key>-<nonce>.part`.
fn extract_tmp_key(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let rest = name.strip_prefix("tmp-")?;
    let (key, _) = rest.split_once('-')?;
    is_sha256_hex(key).then(|| key.to_string())
}

pub(super) async fn remove_file_if_exists(path: &Path) -> bool {
    match tokio::fs::remove_file(path).await {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "failed removing cache file");
            false
        }
    }
}
