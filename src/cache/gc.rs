//! Garbage collection: expiry, LRU eviction, and orphan/temp reaping.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

use crate::config::CacheConfig;
use crate::crypto::is_sha256_hex;
use crate::db::Db;
use crate::db::cache::CacheEntry;
use crate::error::{AppError, AppResult};

use super::TMP_DIR_NAME;
use super::inner::InFlightMap;
use super::paths::{resolve_entry_path, secs_to_ms};
use super::types::Clock;

/// Summary returned by [`crate::cache::PassThroughCache::gc`] and [`gc_offline`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GcReport {
    pub expired_removed: usize,
    pub missing_file_removed: usize,
    pub lru_evicted: usize,
    pub orphans_removed: usize,
    pub bytes_freed: u64,
    pub bytes_remaining: u64,
}

/// Run cache garbage collection without constructing an origin (used by
/// `lumen cache gc` CLI).
pub async fn gc_offline(
    db: &Db,
    cache_dir: &Path,
    config: &CacheConfig,
    clock: &dyn Clock,
) -> AppResult<GcReport> {
    let empty = HashSet::new();
    gc_impl(db, cache_dir, config, clock, &empty, None).await
}

pub(super) async fn gc_impl(
    db: &Db,
    cache_dir: &Path,
    config: &CacheConfig,
    clock: &dyn Clock,
    active_keys: &HashSet<String>,
    in_flight: Option<&InFlightMap>,
) -> AppResult<GcReport> {
    let now = clock.now_ms();
    let max_age_ms = secs_to_ms(config.ttl_secs).saturating_add(secs_to_ms(config.grace_secs));
    let neg_ttl_ms = secs_to_ms(config.neg_ttl_secs);

    let entries = db.list_cache_entries_lru().await?;
    let mut report = GcReport::default();
    let mut surviving: Vec<(CacheEntry, PathBuf, u64)> = Vec::new();
    let mut total_bytes: u64 = 0;

    // Pass 1: remove expired entries and rows whose file vanished.
    for entry in entries {
        let age_ms = now.saturating_sub(entry.fetched_at);
        match entry.path.as_deref() {
            None => {
                if age_ms >= neg_ttl_ms {
                    db.delete_cache_entry(&entry.key).await?;
                    report.expired_removed += 1;
                }
            }
            Some(rel_path) => {
                let Ok(full_path) = resolve_entry_path(cache_dir, rel_path) else {
                    db.delete_cache_entry(&entry.key).await?;
                    report.missing_file_removed += 1;
                    continue;
                };
                if !tokio::fs::try_exists(&full_path).await.unwrap_or(false) {
                    db.delete_cache_entry(&entry.key).await?;
                    report.missing_file_removed += 1;
                    continue;
                }
                let bytes = u64::try_from(entry.bytes).unwrap_or(0);
                if age_ms >= max_age_ms && !active_keys.contains(&entry.key) {
                    db.delete_cache_entry(&entry.key).await?;
                    remove_file_if_exists(&full_path).await;
                    report.expired_removed += 1;
                    report.bytes_freed = report.bytes_freed.saturating_add(bytes);
                } else {
                    total_bytes = total_bytes.saturating_add(bytes);
                    surviving.push((entry, full_path, bytes));
                }
            }
        }
    }

    // Pass 2: LRU-evict surviving entries while over max_bytes.
    let mut live_paths: HashSet<PathBuf> = HashSet::with_capacity(surviving.len());
    for (entry, full_path, bytes) in surviving {
        if total_bytes > config.max_bytes && !active_keys.contains(&entry.key) {
            db.delete_cache_entry(&entry.key).await?;
            remove_file_if_exists(&full_path).await;
            total_bytes = total_bytes.saturating_sub(bytes);
            report.lru_evicted += 1;
            report.bytes_freed = report.bytes_freed.saturating_add(bytes);
        } else {
            live_paths.insert(full_path);
        }
    }

    // Pass 3: reap orphan committed files (crash between rename & DB insert)
    // and leftover temp files under `<cache_dir>/.tmp`.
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
            // download that finished concurrently during GC is never reaped.
            if !candidate.is_temp && db.get_cache_entry(k).await?.is_some() {
                continue;
            }
        }
        let size = tokio::fs::metadata(&candidate.path)
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        if remove_file_if_exists(&candidate.path).await {
            report.orphans_removed += 1;
            report.bytes_freed = report.bytes_freed.saturating_add(size);
        }
    }

    report.bytes_remaining = total_bytes;
    Ok(report)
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
                    let associated_key = fpath
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .filter(|s| is_sha256_hex(s))
                        .map(str::to_string);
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
