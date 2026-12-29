//! Garbage collection: expiry, LRU eviction, and orphan/temp reaping.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use super::types::MaintenanceError;
use crate::config::CacheConfig;
use crate::crypto::is_sha256_hex;
use crate::db::Db;
use crate::db::DbResult;
use crate::db::cache::CacheEntry;
use crate::db::sync::PurgedCacheFile;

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
) -> Result<GcReport, MaintenanceError> {
    let lock_dir = cache_dir.to_path_buf();
    let lock = tokio::task::spawn_blocking(move || CacheLock::try_exclusive(&lock_dir))
        .await
        .map_err(|e| MaintenanceError::Internal(format!("cache lock task failed: {e}")))??;

    let empty = HashSet::new();
    let report = gc_impl(GcScope {
        db,
        cache_dir,
        config,
        clock,
        active_keys: &empty,
        in_flight: None,
        orphan_min_age: Some(OFFLINE_ORPHAN_GRACE),
    })
    .await?;
    drop(lock);
    Ok(report)
}

/// What one garbage collection pass works on.
#[derive(Clone, Copy)]
pub(super) struct GcScope<'a> {
    pub(super) db: &'a Db,
    pub(super) cache_dir: &'a Path,
    pub(super) config: &'a CacheConfig,
    pub(super) clock: &'a dyn Clock,
    /// Keys that must not be evicted, in addition to `in_flight`.
    pub(super) active_keys: &'a HashSet<String>,
    pub(super) in_flight: Option<&'a InFlightMap>,
    /// Orphan files younger than this are left alone.
    pub(super) orphan_min_age: Option<Duration>,
}

pub(super) async fn gc_impl(scope: GcScope<'_>) -> Result<GcReport, MaintenanceError> {
    let entries = scope.db.list_cache_entries_lru().await?;
    let ineligible_keys = scope.db.list_ineligible_cache_keys().await?;
    gc_with_snapshot(scope, entries, &ineligible_keys).await
}

pub(super) async fn gc_with_snapshot(
    scope: GcScope<'_>,
    entries: Vec<CacheEntry>,
    ineligible_keys: &HashSet<String>,
) -> Result<GcReport, MaintenanceError> {
    let mut run = GcRun {
        scope,
        report: GcReport::default(),
        total_bytes: 0,
        live_paths: HashSet::new(),
    };
    let surviving = run.expire(entries, ineligible_keys).await?;
    run.evict_lru(surviving).await?;
    run.reap_orphans().await?;
    run.report.bytes_remaining = run.total_bytes;
    Ok(run.report)
}

/// A cache entry that outlived [`GcRun::expire`], with its file on disk.
struct Survivor {
    entry: CacheEntry,
    full_path: PathBuf,
    bytes: u64,
}

#[derive(Clone, Copy)]
enum EvictReason {
    Expired,
    Ineligible,
    MissingFile,
    Lru,
}

struct GcRun<'a> {
    scope: GcScope<'a>,
    report: GcReport,
    /// Bytes held by the rows that remain.
    total_bytes: u64,
    /// Files that the orphan pass must keep.
    live_paths: HashSet<PathBuf>,
}

impl GcRun<'_> {
    fn is_busy(&self, key: &str) -> bool {
        self.scope.active_keys.contains(key) || is_key_in_flight(self.scope.in_flight, key)
    }

    /// Delete `entry`'s row, and its `file` if given, unless the row changed
    /// since the snapshot; a concurrent refresh can then never have its new
    /// row or file deleted.
    async fn evict(
        &mut self,
        entry: &CacheEntry,
        reason: EvictReason,
        file: Option<&Path>,
    ) -> DbResult<()> {
        let deleted = self
            .scope
            .db
            .delete_cache_entry_if_unchanged(
                &entry.key,
                entry.fetched_at,
                entry.last_access,
                entry.path.as_deref(),
            )
            .await?;
        if !deleted {
            return self.account_for_current_entry(&entry.key).await;
        }
        let counter = match reason {
            EvictReason::Expired => &mut self.report.expired_removed,
            EvictReason::Ineligible => &mut self.report.ineligible_removed,
            EvictReason::MissingFile => &mut self.report.missing_file_removed,
            EvictReason::Lru => &mut self.report.lru_evicted,
        };
        *counter += 1;
        if let Some(file) = file {
            remove_file_if_exists(file).await;
            let bytes = u64::try_from(entry.bytes).unwrap_or(0);
            self.report.bytes_freed = self.report.bytes_freed.saturating_add(bytes);
        }
        Ok(())
    }

    /// When a conditional delete observes that an entry changed concurrently
    /// (e.g. a refresh replaced the row with a new content-addressed path),
    /// preserve the refreshed row's byte accounting and protect its file from
    /// the orphan pass.
    async fn account_for_current_entry(&mut self, key: &str) -> DbResult<()> {
        if let Some(current) = self.scope.db.get_cache_entry(key).await?
            && let Some(cur_rel) = current.path.as_deref()
            && let Ok(cur_path) = resolve_entry_path(self.scope.cache_dir, cur_rel)
        {
            self.total_bytes = self
                .total_bytes
                .saturating_add(u64::try_from(current.bytes).unwrap_or(0));
            self.live_paths.insert(cur_path);
        }
        Ok(())
    }

    /// Pass 1: remove expired and ineligible entries and rows whose file
    /// vanished.
    async fn expire(
        &mut self,
        entries: Vec<CacheEntry>,
        ineligible_keys: &HashSet<String>,
    ) -> DbResult<Vec<Survivor>> {
        let config = self.scope.config;
        let now = self.scope.clock.now_ms();
        let max_age_ms = secs_to_ms(config.ttl_secs).saturating_add(secs_to_ms(config.grace_secs));
        let neg_ttl_ms = secs_to_ms(config.neg_ttl_secs);

        let mut surviving = Vec::new();
        for entry in entries {
            let age_ms = now.saturating_sub(entry.fetched_at);
            let busy = self.is_busy(&entry.key);
            let stale_reason = |max_age: i64| {
                if ineligible_keys.contains(&entry.key) {
                    Some(EvictReason::Ineligible)
                } else {
                    (age_ms >= max_age).then_some(EvictReason::Expired)
                }
            };
            let Some(rel_path) = entry.path.as_deref() else {
                if !busy && let Some(reason) = stale_reason(neg_ttl_ms) {
                    self.evict(&entry, reason, None).await?;
                }
                continue;
            };
            let full_path = match resolve_entry_path(self.scope.cache_dir, rel_path) {
                Ok(path) if tokio::fs::try_exists(&path).await.unwrap_or(false) => path,
                Ok(_) | Err(_) => {
                    if !busy {
                        self.evict(&entry, EvictReason::MissingFile, None).await?;
                    }
                    continue;
                }
            };
            match stale_reason(max_age_ms) {
                Some(reason) if !busy => {
                    self.evict(&entry, reason, Some(&full_path)).await?;
                }
                Some(_) | None => {
                    let bytes = u64::try_from(entry.bytes).unwrap_or(0);
                    self.total_bytes = self.total_bytes.saturating_add(bytes);
                    surviving.push(Survivor {
                        entry,
                        full_path,
                        bytes,
                    });
                }
            }
        }
        Ok(surviving)
    }

    /// Pass 2: LRU-evict surviving entries while over `max_bytes`.
    async fn evict_lru(&mut self, surviving: Vec<Survivor>) -> DbResult<()> {
        self.live_paths.reserve(surviving.len());
        for survivor in surviving {
            let Survivor {
                entry,
                full_path,
                bytes,
            } = survivor;
            if self.total_bytes > self.scope.config.max_bytes && !self.is_busy(&entry.key) {
                // A row that changed since the snapshot is re-added at its
                // current size by `evict`.
                self.total_bytes = self.total_bytes.saturating_sub(bytes);
                self.evict(&entry, EvictReason::Lru, Some(&full_path))
                    .await?;
            } else {
                self.live_paths.insert(full_path);
            }
        }
        Ok(())
    }

    /// Pass 3: reap orphan committed files (crash between rename & DB insert,
    /// or superseded content-addressed files) and leftover temp files under
    /// `<cache_dir>/.tmp`.
    async fn reap_orphans(&mut self) -> Result<(), MaintenanceError> {
        let now = self.scope.clock.now_ms();
        let scan_dir = self.scope.cache_dir.to_path_buf();
        let disk_files = tokio::task::spawn_blocking(move || scan_cache_files(&scan_dir))
            .await
            .map_err(|e| MaintenanceError::Internal(format!("cache gc scan task failed: {e}")))?;

        for candidate in disk_files {
            if self.live_paths.contains(&candidate.path) {
                continue;
            }
            if let Some(ref k) = candidate.associated_key {
                if self.is_busy(k) {
                    continue;
                }
                // Re-check DB before unlinking committed-looking files so a
                // download that finished concurrently during GC is never
                // reaped, while superseded content-addressed files for the
                // same key are still recognized as orphans.
                if !candidate.is_temp
                    && let Some(entry) = self.scope.db.get_cache_entry(k).await?
                    && let Some(rel) = entry.path.as_deref()
                    && resolve_entry_path(self.scope.cache_dir, rel)
                        .ok()
                        .as_deref()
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
            if let Some(min_age) = self.scope.orphan_min_age
                && !is_older_than_grace(&meta, now, min_age)
            {
                continue;
            }
            let size = meta.len();
            if remove_file_if_exists(&candidate.path).await {
                self.report.orphans_removed += 1;
                self.report.bytes_freed = self.report.bytes_freed.saturating_add(size);
            }
        }
        Ok(())
    }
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
