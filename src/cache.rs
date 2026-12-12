//! Read-through, download-then-serve disk image cache.
//!
//! Design (PLAN.md):
//! - Key = `sha256(account_id|provider|provider_key|content_version|bucket)`.
//! - Committed files live at `<cache_dir>/ab/cd/<key>-<etag>.jpg`
//!   (content-addressed by representation ETag so concurrent refreshes never
//!   overwrite an active reader's bytes); metadata lives in SQLite
//!   `cache_entries` (`path IS NULL` marks a negative entry).
//! - Single-flight per key: the first caller spawns a **cache-owned** task
//!   (not tied to any request future, so client disconnects never cancel the
//!   download) that streams origin bytes through [`CappedWriter`] into a temp
//!   file under `<cache_dir>/.tmp`, validates `image/*` content-type and the
//!   hard byte cap, atomically renames into place, and inserts the DB row.
//! - Grace (stale-if-error): entries past `ttl` but within `ttl + grace` try
//!   a single-flight refetch and fall back to serving `STALE` if the origin
//!   fails transiently.
//! - Eviction (`gc`): removes expired entries (past `ttl + grace` and expired
//!   negative entries), cleans rows whose file vanished, LRU-evicts over
//!   `max_bytes`, and reaps orphan/temp files left by crashes.

mod fetch;
mod gc;
mod inner;
mod lock;
mod paths;
mod types;

#[cfg(test)]
mod tests;

pub use gc::{GcReport, OFFLINE_ORPHAN_GRACE, gc_offline, purge_cache_files};
pub use lock::CacheLock;
pub use paths::cache_key;
pub use types::{CacheDrainReport, CacheError, CacheHit, CacheStatus, Clock, SystemClock};

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{OnceCell, Semaphore, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::config::CacheConfig;
use crate::db::Db;
use crate::db::cache::{CacheEntry, NegativeKind};
use crate::db::sync::PurgedCacheFile;
use crate::error::AppResult;
use crate::providers::{ImageOrigin, MediaRef, SizeBucket};

use fetch::download_and_commit;
use inner::{InFlightGuard, InFlightResult, Inner, TaskKind};
use paths::{ms_to_age_secs, resolve_entry_path, secs_to_ms};
use types::SharedFetchError;

/// Throttle `last_access` DB writes to at most once per hour per entry
/// (PLAN.md: LRU is approximate by design).
const LAST_ACCESS_THROTTLE_MS: i64 = 3_600_000;
/// Maximum concurrent fire-and-forget prefetch downloads (PLAN.md).
const PREFETCH_CONCURRENCY: usize = 2;
/// Maximum concurrent outbound origin downloads and open `.tmp` files across
/// all cache misses (on-demand + prefetch). Exceeding `PREFETCH_CONCURRENCY`
/// leaves slots for interactive TV requests even when background prefetch is
/// saturated.
pub(super) const FETCH_CONCURRENCY: usize = 4;
const TMP_DIR_NAME: &str = ".tmp";

/// Read-through, download-then-serve image cache. Cheaply `Clone`able.
#[derive(Clone)]
pub struct PassThroughCache {
    inner: Arc<Inner>,
}

impl PassThroughCache {
    /// Construct a cache and acquire an exclusive advisory lock on `cache_dir`
    /// (creating `cache_dir` if needed). Fails with [`crate::error::AppError::CacheLocked`]
    /// if another server or offline GC already holds the lock.
    pub fn try_new(
        db: Db,
        origin: Arc<dyn ImageOrigin>,
        cache_dir: PathBuf,
        config: CacheConfig,
    ) -> AppResult<Self> {
        Self::try_with_clock(db, origin, cache_dir, config, Arc::new(SystemClock))
    }

    /// Like [`Self::try_new`] with an injected [`Clock`].
    pub fn try_with_clock(
        db: Db,
        origin: Arc<dyn ImageOrigin>,
        cache_dir: PathBuf,
        config: CacheConfig,
        clock: Arc<dyn Clock>,
    ) -> AppResult<Self> {
        let dir_lock = CacheLock::try_exclusive(&cache_dir)?;
        Ok(Self::from_parts(
            db,
            origin,
            cache_dir,
            config,
            clock,
            Some(dir_lock),
        ))
    }

    pub fn new(
        db: Db,
        origin: Arc<dyn ImageOrigin>,
        cache_dir: PathBuf,
        config: CacheConfig,
    ) -> Self {
        Self::with_clock(db, origin, cache_dir, config, Arc::new(SystemClock))
    }

    pub fn with_clock(
        db: Db,
        origin: Arc<dyn ImageOrigin>,
        cache_dir: PathBuf,
        config: CacheConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let dir_lock = match CacheLock::try_exclusive(&cache_dir) {
            Ok(lock) => Some(lock),
            Err(err) => {
                tracing::warn!(
                    cache_dir = %cache_dir.display(),
                    error = %err,
                    "could not acquire exclusive cache directory lock"
                );
                None
            }
        };
        Self::from_parts(db, origin, cache_dir, config, clock, dir_lock)
    }

    fn from_parts(
        db: Db,
        origin: Arc<dyn ImageOrigin>,
        cache_dir: PathBuf,
        config: CacheConfig,
        clock: Arc<dyn Clock>,
        dir_lock: Option<CacheLock>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                db,
                origin,
                cache_dir,
                config,
                clock,
                in_flight: Mutex::new(HashMap::new()),
                prefetch_sem: Arc::new(Semaphore::new(PREFETCH_CONCURRENCY)),
                fetch_sem: Arc::new(Semaphore::new(FETCH_CONCURRENCY)),
                shutdown_token: CancellationToken::new(),
                tasks: Mutex::new(JoinSet::new()),
                panicked_tasks: AtomicUsize::new(0),
                approx_bytes: AtomicU64::new(0),
                approx_bytes_seeded: OnceCell::new(),
                gc_scheduled: AtomicBool::new(false),
                gc_lock: tokio::sync::Mutex::new(()),
                _dir_lock: dir_lock,
            }),
        }
    }

    pub fn config(&self) -> &CacheConfig {
        &self.inner.config
    }

    pub fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.inner.clock)
    }

    /// Return a committed file on disk for `(item, bucket)`, fetching through
    /// the origin on MISS or TTL expiry with single-flight coalescing and
    /// stale-if-error grace fallback.
    pub async fn get_or_fetch(
        &self,
        item: &MediaRef,
        bucket: SizeBucket,
    ) -> Result<CacheHit, CacheError> {
        let key = cache_key(item, bucket);
        let now = self.inner.clock.now_ms();
        let ttl_ms = secs_to_ms(self.inner.config.ttl_secs);
        let grace_ms = secs_to_ms(self.inner.config.grace_secs);
        let neg_ttl_ms = secs_to_ms(self.inner.config.neg_ttl_secs);

        let mut stale_candidate: Option<CacheHit> = None;

        if let Some(entry) = self.inner.db.get_cache_entry(&key).await? {
            let age_ms = now.saturating_sub(entry.fetched_at);
            match entry.path.as_deref() {
                None => {
                    // Negative entry (404 or permanent origin rejection).
                    if neg_ttl_ms > 0 && age_ms < neg_ttl_ms {
                        return Err(
                            match entry.negative_kind.unwrap_or(NegativeKind::NotFound) {
                                NegativeKind::NotFound => CacheError::NotFound,
                                NegativeKind::TooLarge => CacheError::Upstream(
                                    "origin image exceeded max size (cached)".to_string(),
                                ),
                                NegativeKind::InvalidContentType => CacheError::Upstream(
                                    "origin returned disallowed content-type (cached)".to_string(),
                                ),
                            },
                        );
                    }
                }
                Some(rel_path) => {
                    let full_path = match resolve_entry_path(&self.inner.cache_dir, rel_path) {
                        Ok(p) => p,
                        Err(err) => {
                            tracing::warn!(key = %key, error = %err, "deleting corrupt cache entry path");
                            let _ = self
                                .inner
                                .db
                                .delete_cache_entry_if_unchanged(
                                    &key,
                                    entry.fetched_at,
                                    entry.last_access,
                                    Some(rel_path),
                                )
                                .await?;
                            return self.fetch_and_finish(item, bucket, &key, None).await;
                        }
                    };
                    let exists = tokio::fs::try_exists(&full_path).await.unwrap_or(false);
                    if !exists {
                        // DB row with missing file => treat as MISS, clean row
                        // conditionally so a concurrent refresh is never clobbered.
                        let _ = self
                            .inner
                            .db
                            .delete_cache_entry_if_unchanged(
                                &key,
                                entry.fetched_at,
                                entry.last_access,
                                Some(rel_path),
                            )
                            .await?;
                    } else if age_ms < ttl_ms {
                        self.maybe_touch(&entry, now).await;
                        return Ok(CacheHit {
                            key: key.clone(),
                            path: full_path,
                            content_type: entry
                                .content_type
                                .unwrap_or_else(|| "application/octet-stream".to_string()),
                            bytes: u64::try_from(entry.bytes).unwrap_or(0),
                            etag: entry.etag.filter(|s| !s.is_empty()).unwrap_or(key),
                            age_secs: ms_to_age_secs(age_ms),
                            ttl_secs: self.inner.config.ttl_secs,
                            status: CacheStatus::Hit,
                        });
                    } else if age_ms < ttl_ms.saturating_add(grace_ms) {
                        // Past TTL, within grace: try refetch, keep as fallback.
                        stale_candidate = Some(CacheHit {
                            key: key.clone(),
                            path: full_path,
                            content_type: entry
                                .content_type
                                .unwrap_or_else(|| "application/octet-stream".to_string()),
                            bytes: u64::try_from(entry.bytes).unwrap_or(0),
                            etag: entry
                                .etag
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| key.clone()),
                            age_secs: ms_to_age_secs(age_ms),
                            ttl_secs: self.inner.config.ttl_secs,
                            status: CacheStatus::Stale,
                        });
                    }
                    // Past ttl + grace: do not keep stale candidate; refetch.
                }
            }
        }

        self.fetch_and_finish(item, bucket, &key, stale_candidate)
            .await
    }

    async fn fetch_and_finish(
        &self,
        item: &MediaRef,
        bucket: SizeBucket,
        key: &str,
        stale_candidate: Option<CacheHit>,
    ) -> Result<CacheHit, CacheError> {
        let mut rx = self.join_or_spawn_fetch(item, bucket, key)?;
        let result = match rx.wait_for(|v| v.is_some()).await {
            Ok(guard) => match guard.as_ref() {
                Some(res) => res.clone(),
                None => Err(SharedFetchError::Internal(
                    "in-flight watch woke without result".to_string(),
                )),
            },
            Err(_) => {
                // Reap completed/panicked handles promptly so a panicked fetch
                // task's JoinError is logged without waiting for shutdown.
                self.inner.reap_finished_tasks();
                Err(SharedFetchError::Internal(
                    "cache fetch task terminated unexpectedly".to_string(),
                ))
            }
        };

        match result {
            Ok(committed) => Ok(CacheHit {
                key: key.to_string(),
                path: committed.path,
                content_type: committed.content_type,
                bytes: committed.bytes,
                etag: committed.etag,
                age_secs: 0,
                ttl_secs: self.inner.config.ttl_secs,
                status: CacheStatus::Miss,
            }),
            Err(err) => {
                if err.allows_stale_fallback()
                    && let Some(stale) = stale_candidate
                    && tokio::fs::try_exists(&stale.path).await.unwrap_or(false)
                {
                    tracing::warn!(
                        key = %key,
                        age_secs = stale.age_secs,
                        error = ?err,
                        "serving stale cached image during grace window after origin failure"
                    );
                    return Ok(stale);
                }
                Err(err.into_cache_error())
            }
        }
    }

    fn join_or_spawn_fetch(
        &self,
        item: &MediaRef,
        bucket: SizeBucket,
        key: &str,
    ) -> Result<watch::Receiver<Option<InFlightResult>>, CacheError> {
        let mut map = self
            .inner
            .in_flight
            .lock()
            .map_err(|_| CacheError::Internal("in-flight map lock poisoned".to_string()))?;

        if let Some(existing) = map.get(key) {
            return Ok(existing.clone());
        }

        let (tx, rx) = watch::channel(None);
        map.insert(key.to_string(), rx.clone());
        drop(map);

        let inner = Arc::clone(&self.inner);
        let item = item.clone();
        let key_owned = key.to_string();
        // Construct the guard before spawning so even if task spawn were
        // skipped, dropping the future immediately removes `key` from `in_flight`.
        let mut guard = InFlightGuard {
            inner: Arc::clone(&inner),
            key: key_owned.clone(),
            armed: true,
        };

        // Cache-owned tracked task: decoupled from the requesting future so
        // client disconnects never cancel an in-progress download, while
        // shutdown can drain or abort it and observe any JoinError.
        self.inner.spawn_task(TaskKind::Fetch, async move {
            let permit = tokio::select! {
                biased;
                () = inner.shutdown_token.cancelled() => {
                    Err(SharedFetchError::OriginTransient(
                        "origin fetch cancelled during shutdown".to_string(),
                    ))
                }
                acquired = Arc::clone(&inner.fetch_sem).acquire_owned() => {
                    acquired.map_err(|_| {
                        SharedFetchError::Internal("fetch concurrency semaphore closed".to_string())
                    })
                }
            };
            let result = match permit {
                Ok(_permit) => download_and_commit(&inner, &item, bucket, &key_owned).await,
                Err(err) => Err(err),
            };
            // Remove from in_flight BEFORE broadcasting so any brand-new
            // caller arriving after this point reads the freshly committed DB
            // row directly while existing waiters still receive `result`.
            guard.release();
            if tx.send(Some(result)).is_err() {
                tracing::debug!(
                    key = %key_owned,
                    "in-flight fetch completed with no remaining waiters"
                );
            }
        });

        Ok(rx)
    }

    async fn maybe_touch(&self, entry: &CacheEntry, now_ms: i64) {
        if now_ms.saturating_sub(entry.last_access) < LAST_ACCESS_THROTTLE_MS {
            return;
        }
        if let Err(err) = self.inner.db.touch_cache_entry(&entry.key, now_ms).await {
            // Approximate LRU: never fail a fresh cache hit on a touch error.
            tracing::warn!(key = %entry.key, error = %err, "failed updating cache last_access");
        }
    }

    /// Fire-and-forget prefetch for upcoming slideshow items. Bounded to
    /// [`PREFETCH_CONCURRENCY`] in-flight tasks with permits acquired *before*
    /// spawning; when saturated or draining, remaining items are shed
    /// immediately without blocking the caller.
    pub fn prefetch(&self, items: Vec<(MediaRef, SizeBucket)>) {
        if self.inner.shutdown_token.is_cancelled() {
            return;
        }
        for (item, bucket) in items {
            if self.inner.shutdown_token.is_cancelled() {
                break;
            }
            let Ok(permit) = Arc::clone(&self.inner.prefetch_sem).try_acquire_owned() else {
                break;
            };
            let cache = self.clone();
            self.inner.spawn_task(TaskKind::Prefetch, async move {
                let _permit = permit;
                if let Err(err) = cache.get_or_fetch(&item, bucket).await {
                    tracing::debug!(
                        media_id = item.media_id,
                        bucket = bucket.as_str(),
                        error = %err,
                        "background prefetch skipped/failed"
                    );
                }
            });
        }
    }

    /// Signal that shutdown draining has started, preventing any new background
    /// prefetches from being enqueued while allowing in-flight work to finish.
    pub fn begin_shutdown(&self) {
        self.inner.shutdown_token.cancel();
    }

    pub fn is_shutting_down(&self) -> bool {
        self.inner.shutdown_token.is_cancelled()
    }

    /// Number of background cache task panics observed so far via `JoinError`.
    pub fn panicked_task_count(&self) -> usize {
        self.inner.panicked_tasks.load(Ordering::SeqCst)
    }

    /// Wait until all currently spawned background prefetch tasks have finished
    /// without putting the cache into shutdown mode. Useful for deterministic
    /// tests that keep using the cache afterwards.
    pub async fn drain_prefetches(&self) {
        let count = u32::try_from(PREFETCH_CONCURRENCY).unwrap_or(1);
        if let Ok(permits) = self.inner.prefetch_sem.acquire_many(count).await {
            drop(permits);
        }
        self.inner.reap_finished_tasks();
    }

    /// Stop accepting new prefetches and wait up to `timeout` for all tracked
    /// background fetch and prefetch tasks to complete, aborting any stragglers
    /// once the deadline expires.
    pub async fn drain(&self, timeout: Duration) -> CacheDrainReport {
        self.drain_until(tokio::time::Instant::now() + timeout)
            .await
    }

    /// Like [`Self::drain`], sharing a caller-supplied overall shutdown deadline.
    pub async fn drain_until(&self, deadline: tokio::time::Instant) -> CacheDrainReport {
        self.begin_shutdown();
        let mut report = CacheDrainReport::default();
        let mut current_batch = self.inner.take_pending_tasks();

        // Synchronously reap already-completed tasks first so we do not report
        // a timeout when every task finished before `deadline`.
        while let Some(res) = current_batch.try_join_next() {
            self.inner.observe_join_result(res, Some(&mut report));
        }

        let mut timed_out = false;
        if !current_batch.is_empty() || self.inner.has_pending_tasks() {
            let wait_res = tokio::time::timeout_at(deadline, async {
                loop {
                    if current_batch.is_empty() {
                        current_batch = self.inner.take_pending_tasks();
                        if current_batch.is_empty() {
                            break;
                        }
                    }
                    while let Some(res) = current_batch.join_next().await {
                        self.inner.observe_join_result(res, Some(&mut report));
                    }
                }
            })
            .await;
            if wait_res.is_err() {
                timed_out = true;
            }
        }

        if timed_out {
            report.timed_out = true;
            loop {
                if !current_batch.is_empty() {
                    current_batch.abort_all();
                    while let Some(res) = current_batch.join_next().await {
                        self.inner.observe_join_result(res, Some(&mut report));
                    }
                }
                current_batch = self.inner.take_pending_tasks();
                if current_batch.is_empty() {
                    break;
                }
            }
            tracing::warn!(
                completed = report.completed,
                aborted = report.aborted,
                panicked = report.panicked,
                "cache shutdown drain deadline expired; aborted remaining background tasks"
            );
        }

        report
    }

    /// Best-effort unlink of disk files whose `cache_entries` rows were purged
    /// during sync (deleted, swept, trashed, archived, or locked), updating
    /// approximate byte accounting.
    pub async fn purge_files(&self, purged: &[PurgedCacheFile]) -> usize {
        let removed = purge_cache_files(&self.inner.cache_dir, purged).await;
        let purged_bytes: u64 = purged
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.bytes));
        self.inner.subtract_approx_bytes(purged_bytes);
        removed
    }

    /// Reap expired entries, ineligible media entries, missing-file rows,
    /// LRU-over-cap entries, and orphan/temp files on disk while sparing any
    /// actively in-flight keys. Serialized across periodic janitor runs,
    /// budget-triggered background GC, and direct callers.
    pub async fn gc(&self) -> AppResult<GcReport> {
        self.inner.run_gc().await
    }

    #[cfg(test)]
    fn snapshot_active_keys(&self) -> std::collections::HashSet<String> {
        self.inner.snapshot_active_keys()
    }
}
