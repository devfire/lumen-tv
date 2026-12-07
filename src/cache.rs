//! Read-through, download-then-serve disk image cache.
//!
//! Design (PLAN.md):
//! - Key = `sha256(account_id|provider|provider_key|content_version|bucket)`.
//! - Committed files live at `<cache_dir>/ab/cd/<key>.jpg`; metadata lives in
//!   SQLite `cache_entries` (`path IS NULL` marks a negative 404 entry).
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

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinError, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::config::CacheConfig;
use crate::crypto::{is_sha256_hex, sha256_hex};
use crate::db::cache::CacheEntry;
use crate::db::{Db, now_ms};
use crate::error::{AppError, AppResult};
use crate::providers::{
    ImageOrigin, MediaRef, OriginError, SizeBucket, validate_image_content_type,
};

/// Throttle `last_access` DB writes to at most once per hour per entry
/// (PLAN.md: LRU is approximate by design).
const LAST_ACCESS_THROTTLE_MS: i64 = 3_600_000;
/// Maximum concurrent fire-and-forget prefetch downloads (PLAN.md).
const PREFETCH_CONCURRENCY: usize = 2;
const TMP_DIR_NAME: &str = ".tmp";

/// Wall-clock source for cache freshness, grace, negative TTL and LRU touch
/// throttling. Injected so tests never rely on real sleeps.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
}

/// Production clock backed by `SystemTime::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        now_ms()
    }
}

/// Cache outcome header value (`X-Cache`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheStatus {
    Hit,
    Miss,
    Stale,
}

impl CacheStatus {
    pub fn as_header_value(self) -> &'static str {
        match self {
            Self::Hit => "HIT",
            Self::Miss => "MISS",
            Self::Stale => "STALE",
        }
    }
}

/// A committed cached image ready to be served by the HTTP handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheHit {
    pub key: String,
    pub path: PathBuf,
    pub content_type: String,
    pub bytes: u64,
    pub etag: String,
    pub age_secs: u64,
    pub ttl_secs: u64,
    pub status: CacheStatus,
}

/// Summary returned by [`PassThroughCache::gc`] and [`gc_offline`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GcReport {
    pub expired_removed: usize,
    pub missing_file_removed: usize,
    pub lru_evicted: usize,
    pub orphans_removed: usize,
    pub bytes_freed: u64,
    pub bytes_remaining: u64,
}

/// Summary of tracked background cache tasks observed during graceful shutdown.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CacheDrainReport {
    pub completed: usize,
    pub panicked: usize,
    pub aborted: usize,
    pub timed_out: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaskKind {
    Fetch,
    Prefetch,
}

impl TaskKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Fetch => "fetch",
            Self::Prefetch => "prefetch",
        }
    }
}

#[derive(Debug, Error)]
pub enum CacheError {
    #[error("cached item not found at origin")]
    NotFound,
    #[error("account needs relink")]
    NeedsRelink,
    #[error("origin error: {0}")]
    Upstream(String),
    #[error("database error: {0}")]
    Db(#[from] AppError),
    #[error("cache i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("cache internal error: {0}")]
    Internal(String),
}

impl From<CacheError> for AppError {
    fn from(err: CacheError) -> Self {
        match err {
            CacheError::NotFound => Self::NotFound,
            CacheError::NeedsRelink => Self::NeedsRelink,
            CacheError::Upstream(msg) => Self::Upstream(msg),
            CacheError::Db(e) => e,
            CacheError::Io(e) => Self::Io(e),
            CacheError::Internal(msg) => Self::Internal(msg),
        }
    }
}

/// Cloneable error shared across coalesced waiters via `watch`.
#[derive(Debug, Clone)]
enum SharedFetchError {
    NotFound,
    NeedsRelink,
    OriginTransient(String),
    Internal(String),
}

impl SharedFetchError {
    fn allows_stale_fallback(&self) -> bool {
        matches!(self, Self::OriginTransient(_))
    }

    fn into_cache_error(self) -> CacheError {
        match self {
            Self::NotFound => CacheError::NotFound,
            Self::NeedsRelink => CacheError::NeedsRelink,
            Self::OriginTransient(msg) => CacheError::Upstream(msg),
            Self::Internal(msg) => CacheError::Internal(msg),
        }
    }
}

#[derive(Debug, Clone)]
struct CommittedObject {
    path: PathBuf,
    content_type: String,
    bytes: u64,
    etag: String,
}

/// Strong HTTP representation ETag derived from the normalized `Content-Type`
/// and SHA-256 hex digest of the downloaded bytes (RFC 9110 §8.8.3).
fn representation_etag(content_type: &str, content_sha256: &str) -> String {
    let raw = format!("{content_type}|{content_sha256}");
    sha256_hex(raw.as_bytes())
}

type InFlightResult = Result<CommittedObject, SharedFetchError>;
type InFlightMap = Mutex<HashMap<String, watch::Receiver<Option<InFlightResult>>>>;

/// Deterministic cache key: `sha256(account_id|provider|item_key|content_version|bucket)`.
pub fn cache_key(item: &MediaRef, bucket: SizeBucket) -> String {
    let raw = format!(
        "{}|{}|{}|{}|{}",
        item.account_id,
        item.provider.as_str(),
        item.provider_key,
        item.content_version,
        bucket.as_str()
    );
    sha256_hex(raw.as_bytes())
}

/// Relative storage path `<ab>/<cd>/<key>.jpg` for a validated 64-hex key.
fn rel_path_for_key(key: &str) -> Result<String, CacheError> {
    if !is_sha256_hex(key) {
        return Err(CacheError::Internal(
            "cache key is not a 64-char lowercase hex sha256".to_string(),
        ));
    }
    let (Some(p1), Some(p2)) = (key.get(0..2), key.get(2..4)) else {
        return Err(CacheError::Internal("cache key too short".to_string()));
    };
    Ok(format!("{p1}/{p2}/{key}.jpg"))
}

/// Join a relative path stored in SQLite onto `cache_dir`, rejecting any
/// path-traversal or absolute components (defense in depth against DB tampering).
fn resolve_entry_path(cache_dir: &Path, rel: &str) -> Result<PathBuf, CacheError> {
    if rel.is_empty() {
        return Err(CacheError::Internal("empty cache entry path".to_string()));
    }
    let rel_path = Path::new(rel);
    let mut has_component = false;
    for comp in rel_path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(CacheError::Internal(format!(
                "invalid cache entry path component in {rel:?}"
            )));
        }
        has_component = true;
    }
    if !has_component {
        return Err(CacheError::Internal("empty cache entry path".to_string()));
    }
    Ok(cache_dir.join(rel_path))
}

fn secs_to_ms(secs: u64) -> i64 {
    i64::try_from(secs.saturating_mul(1000)).unwrap_or(i64::MAX)
}

fn ms_to_age_secs(age_ms: i64) -> u64 {
    u64::try_from(age_ms.max(0)).unwrap_or(0) / 1000
}

struct Inner {
    db: Db,
    origin: Arc<dyn ImageOrigin>,
    cache_dir: PathBuf,
    config: CacheConfig,
    clock: Arc<dyn Clock>,
    /// Active single-flight downloads keyed by cache key. Mutex is never held
    /// across an `.await`.
    in_flight: InFlightMap,
    /// Bounds concurrent background prefetches (permits acquired before spawn).
    prefetch_sem: Arc<Semaphore>,
    /// Cancelled when draining starts so new prefetches are shed immediately.
    shutdown_token: CancellationToken,
    /// Tracked background fetch and prefetch tasks so panics are observed via
    /// `JoinError` and shutdown can drain or abort remaining tasks. Mutex is
    /// never held across an `.await`.
    tasks: Mutex<JoinSet<TaskKind>>,
    /// Total panics observed across background cache tasks.
    panicked_tasks: AtomicUsize,
}

impl Inner {
    fn observe_join_result(
        &self,
        res: Result<TaskKind, JoinError>,
        report: Option<&mut CacheDrainReport>,
    ) {
        match res {
            Ok(_kind) => {
                if let Some(r) = report {
                    r.completed += 1;
                }
            }
            Err(err) if err.is_panic() => {
                self.panicked_tasks.fetch_add(1, Ordering::SeqCst);
                tracing::error!(
                    task_id = %err.id(),
                    error = %err,
                    "background cache task panicked"
                );
                if let Some(r) = report {
                    r.panicked += 1;
                }
            }
            Err(err) if err.is_cancelled() => {
                tracing::debug!(task_id = %err.id(), "background cache task cancelled");
                if let Some(r) = report {
                    r.aborted += 1;
                }
            }
            Err(err) => {
                tracing::error!(
                    task_id = %err.id(),
                    error = %err,
                    "background cache task join failed"
                );
            }
        }
    }

    fn reap_finished_tasks(&self) {
        match self.tasks.lock() {
            Ok(mut set) => {
                while let Some(res) = set.try_join_next() {
                    self.observe_join_result(res, None);
                }
            }
            Err(_) => {
                tracing::error!("cache background task set lock poisoned");
            }
        }
    }

    fn spawn_task<F>(&self, kind: TaskKind, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        match self.tasks.lock() {
            Ok(mut set) => {
                while let Some(res) = set.try_join_next() {
                    self.observe_join_result(res, None);
                }
                set.spawn(async move {
                    fut.await;
                    kind
                });
            }
            Err(_) => {
                tracing::error!(
                    kind = kind.as_str(),
                    "cache background task set lock poisoned; skipping spawn"
                );
            }
        }
    }

    fn take_pending_tasks(&self) -> JoinSet<TaskKind> {
        match self.tasks.lock() {
            Ok(mut set) => std::mem::take(&mut *set),
            Err(_) => {
                tracing::error!("cache background task set lock poisoned during drain");
                JoinSet::new()
            }
        }
    }

    fn has_pending_tasks(&self) -> bool {
        self.tasks
            .lock()
            .map(|set| !set.is_empty())
            .unwrap_or(false)
    }
}

/// Read-through, download-then-serve image cache. Cheaply `Clone`able.
#[derive(Clone)]
pub struct PassThroughCache {
    inner: Arc<Inner>,
}

impl PassThroughCache {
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
        Self {
            inner: Arc::new(Inner {
                db,
                origin,
                cache_dir,
                config,
                clock,
                in_flight: Mutex::new(HashMap::new()),
                prefetch_sem: Arc::new(Semaphore::new(PREFETCH_CONCURRENCY)),
                shutdown_token: CancellationToken::new(),
                tasks: Mutex::new(JoinSet::new()),
                panicked_tasks: AtomicUsize::new(0),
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
                    // Negative (404) entry.
                    if neg_ttl_ms > 0 && age_ms < neg_ttl_ms {
                        return Err(CacheError::NotFound);
                    }
                }
                Some(rel_path) => {
                    let full_path = match resolve_entry_path(&self.inner.cache_dir, rel_path) {
                        Ok(p) => p,
                        Err(err) => {
                            tracing::warn!(key = %key, error = %err, "deleting corrupt cache entry path");
                            self.inner.db.delete_cache_entry(&key).await?;
                            return self.fetch_and_finish(item, bucket, &key, None).await;
                        }
                    };
                    let exists = tokio::fs::try_exists(&full_path).await.unwrap_or(false);
                    if !exists {
                        // DB row with missing file => treat as MISS, clean row.
                        self.inner.db.delete_cache_entry(&key).await?;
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
            let result = download_and_commit(&inner, &item, bucket, &key_owned).await;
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
        self.drain_until(tokio::time::Instant::now() + timeout).await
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

    /// Reap expired entries, missing-file rows, LRU-over-cap entries, and
    /// orphan/temp files on disk while sparing any actively in-flight keys.
    pub async fn gc(&self) -> AppResult<GcReport> {
        let active_keys = self.snapshot_active_keys();
        gc_impl(
            &self.inner.db,
            &self.inner.cache_dir,
            &self.inner.config,
            self.inner.clock.as_ref(),
            &active_keys,
            Some(&self.inner.in_flight),
        )
        .await
    }

    fn snapshot_active_keys(&self) -> HashSet<String> {
        self.inner
            .in_flight
            .lock()
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default()
    }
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

async fn gc_impl(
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

struct DiskCandidate {
    path: PathBuf,
    associated_key: Option<String>,
    is_temp: bool,
}

fn scan_cache_files(cache_dir: &Path) -> Vec<DiskCandidate> {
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

async fn remove_file_if_exists(path: &Path) -> bool {
    match tokio::fs::remove_file(path).await {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "failed removing cache file");
            false
        }
    }
}

async fn download_and_commit(
    inner: &Inner,
    item: &MediaRef,
    bucket: SizeBucket,
    key: &str,
) -> InFlightResult {
    let rel_path = rel_path_for_key(key)
        .map_err(|e| SharedFetchError::Internal(e.to_string()))?;
    let final_path = resolve_entry_path(&inner.cache_dir, &rel_path)
        .map_err(|e| SharedFetchError::Internal(e.to_string()))?;

    let tmp_dir = inner.cache_dir.join(TMP_DIR_NAME);
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| SharedFetchError::Internal(format!("create cache tmp dir: {e}")))?;

    let tmp_path = tmp_dir.join(unique_tmp_name(key)?);
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

    let (bytes_written, content_type, etag) =
        match stream_and_commit_tmp(inner, item, bucket, key, &tmp_path, &final_path).await {
            Ok(committed) => {
                // File is now at `final_path`; disarm the temp cleanup guard.
                tmp_guard.disarm();
                committed
            }
            Err(err) => {
                // Clean up the uncommitted temp file asynchronously on all error
                // paths so `TempFileGuard::drop` only fires on panics/aborts.
                remove_file_if_exists(&tmp_path).await;
                tmp_guard.disarm();
                return Err(err);
            }
        };

    let now = inner.clock.now_ms();
    let entry = CacheEntry {
        key: key.to_string(),
        account_id: Some(item.account_id),
        path: Some(rel_path),
        bytes: i64::try_from(bytes_written).unwrap_or(i64::MAX),
        content_type: Some(content_type.clone()),
        etag: Some(etag.clone()),
        fetched_at: now,
        last_access: now,
    };
    if let Err(db_err) = inner.db.upsert_cache_entry(&entry).await {
        // If DB write fails, leave cleanup best-effort (or janitor reaps orphan).
        remove_file_if_exists(&final_path).await;
        return Err(SharedFetchError::Internal(format!(
            "record cache entry in db: {db_err}"
        )));
    }

    Ok(CommittedObject {
        path: final_path,
        content_type,
        bytes: bytes_written,
        etag,
    })
}

/// Streams origin bytes into `tmp_path`, validates size and content-type,
/// flushes, and atomically renames `tmp_path` onto `final_path`.
///
/// The caller owns async removal of `tmp_path` whenever this returns `Err`.
async fn stream_and_commit_tmp(
    inner: &Inner,
    item: &MediaRef,
    bucket: SizeBucket,
    key: &str,
    tmp_path: &Path,
    final_path: &Path,
) -> Result<(u64, String, String), SharedFetchError> {
    let file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)
        .await
        .map_err(|e| SharedFetchError::Internal(format!("create temp cache file: {e}")))?;

    let max_bytes = inner.config.max_object_bytes;
    let mut writer = CappedWriter::new(file, max_bytes);

    let fetch_res = inner
        .origin
        .fetch_image(item, bucket, max_bytes, &mut writer)
        .await;

    let meta = match fetch_res {
        Ok(meta) => meta,
        Err(OriginError::NotFound) => {
            drop(writer);
            // Record negative cache entry and remove any stale copy on disk.
            if inner.config.neg_ttl_secs > 0 {
                let now = inner.clock.now_ms();
                if let Err(db_err) = inner
                    .db
                    .upsert_negative_cache_entry(key, item.account_id, now)
                    .await
                {
                    tracing::warn!(key = %key, error = %db_err, "failed recording negative cache entry");
                }
            }
            remove_file_if_exists(final_path).await;
            return Err(SharedFetchError::NotFound);
        }
        Err(OriginError::NeedsRelink) => {
            return Err(SharedFetchError::NeedsRelink);
        }
        Err(OriginError::TooLarge { max_bytes }) => {
            return Err(SharedFetchError::OriginTransient(format!(
                "origin image exceeded max size ({max_bytes} bytes)"
            )));
        }
        Err(OriginError::InvalidContentType(ct)) => {
            return Err(SharedFetchError::OriginTransient(format!(
                "origin returned disallowed content-type: {ct}"
            )));
        }
        Err(OriginError::Upstream(msg)) => {
            if writer.exceeded {
                return Err(SharedFetchError::OriginTransient(format!(
                    "origin image exceeded max size ({max_bytes} bytes)"
                )));
            }
            return Err(SharedFetchError::OriginTransient(msg));
        }
    };

    // Defense-in-depth validation on the cache side regardless of origin impl.
    if writer.exceeded || writer.written > max_bytes {
        return Err(SharedFetchError::OriginTransient(format!(
            "origin image exceeded max size ({max_bytes} bytes)"
        )));
    }
    if writer.written == 0 {
        return Err(SharedFetchError::OriginTransient(
            "origin returned empty image body".to_string(),
        ));
    }
    let content_type = validate_image_content_type(Some(&meta.content_type))
        .map_err(|err| SharedFetchError::OriginTransient(err.to_string()))?;

    writer
        .flush()
        .await
        .map_err(|e| SharedFetchError::Internal(format!("flush temp file: {e}")))?;
    let (bytes_written, content_sha256) = writer.finish();
    let etag = representation_etag(&content_type, &content_sha256);

    if let Some(parent) = final_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| SharedFetchError::Internal(format!("create cache shard dir: {e}")))?;
    }

    tokio::fs::rename(tmp_path, final_path)
        .await
        .map_err(|e| SharedFetchError::Internal(format!("commit cache file rename: {e}")))?;

    Ok((bytes_written, content_type, etag))
}

fn unique_tmp_name(key: &str) -> Result<String, SharedFetchError> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw)
        .map_err(|_| SharedFetchError::Internal("rng failure generating temp name".to_string()))?;
    let suffix: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("tmp-{key}-{suffix}.part"))
}

/// Hard-capped `AsyncWrite` wrapper so no origin implementation can ever write
/// more than `max_bytes` to disk, streaming a SHA-256 digest of written bytes
/// for content-based HTTP `ETag` generation.
struct CappedWriter<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
    max_bytes: u64,
    exceeded: bool,
}

impl<W> CappedWriter<W> {
    fn new(inner: W, max_bytes: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
            max_bytes,
            exceeded: false,
        }
    }

    /// Consume the writer (closing `inner`) and return `(bytes_written, sha256_hex)`.
    fn finish(self) -> (u64, String) {
        let digest = self.hasher.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        (self.written, hex)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for CappedWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if self.written.saturating_add(len) > self.max_bytes {
            self.exceeded = true;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cache object size limit exceeded",
            )));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                let Some(written_slice) = buf.get(..n) else {
                    return Poll::Ready(Err(io::Error::other(
                        "underlying writer reported more bytes written than buffer length",
                    )));
                };
                self.hasher.update(written_slice);
                self.written = self
                    .written
                    .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Ensures an uncommitted temp file is removed even if a task panics or drops.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            // Avoid blocking a Tokio worker thread if dropped on panic/abort;
            // normal error paths disarm the guard after async removal.
            let remove_temp = |path: PathBuf| {
                if let Err(err) = std::fs::remove_file(&path)
                    && err.kind() != io::ErrorKind::NotFound
                {
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "failed removing uncommitted cache temp file"
                    );
                }
            };
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || remove_temp(path));
            } else {
                remove_temp(path);
            }
        }
    }
}

/// Ensures an in-flight map entry is always removed even if the spawned task
/// panics before completion.
struct InFlightGuard {
    inner: Arc<Inner>,
    key: String,
    armed: bool,
}

impl InFlightGuard {
    fn release(&mut self) {
        if self.armed {
            self.armed = false;
            if let Ok(mut map) = self.inner.in_flight.lock() {
                map.remove(&self.key);
            }
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use tokio::sync::Notify;

    use crate::providers::{FetchMeta, ProviderKind};

    use super::*;

    /// Per-test unique temporary directory that cleans up on drop.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let mut raw = [0u8; 8];
            getrandom::fill(&mut raw).expect("rng");
            let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            let path = std::env::temp_dir().join(format!("lumen-cache-test-{label}-{hex}"));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    struct ManualClock(AtomicI64);

    impl ManualClock {
        fn new(start_ms: i64) -> Self {
            Self(AtomicI64::new(start_ms))
        }

        fn advance_secs(&self, secs: i64) {
            self.0.fetch_add(secs * 1000, Ordering::SeqCst);
        }
    }

    impl Clock for ManualClock {
        fn now_ms(&self) -> i64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    enum ScriptedResponse {
        Image {
            bytes: Vec<u8>,
            content_type: String,
        },
        PartialThenError {
            partial: Vec<u8>,
        },
        Error(OriginError),
        /// Wait on a gate before writing bytes (for coalescing / disconnect tests).
        Gated {
            started: Arc<Notify>,
            release: Arc<Notify>,
            finished: Arc<Notify>,
            bytes: Vec<u8>,
        },
        /// Deliberately panic inside `fetch_image` to test `JoinError` handling.
        Panic(&'static str),
    }

    struct ScriptedOrigin {
        calls: AtomicUsize,
        in_flight_now: AtomicUsize,
        max_concurrent: AtomicUsize,
        queue: Mutex<std::collections::VecDeque<ScriptedResponse>>,
    }

    impl ScriptedOrigin {
        fn new(responses: Vec<ScriptedResponse>) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                in_flight_now: AtomicUsize::new(0),
                max_concurrent: AtomicUsize::new(0),
                queue: Mutex::new(responses.into()),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl ImageOrigin for ScriptedOrigin {
        async fn fetch_image(
            &self,
            _item: &MediaRef,
            _size: SizeBucket,
            _max_bytes: u64,
            out: &mut (dyn AsyncWrite + Send + Unpin),
        ) -> Result<FetchMeta, OriginError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let cur = self.in_flight_now.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_concurrent.fetch_max(cur, Ordering::SeqCst);

            let next = self.queue.lock().expect("lock").pop_front();
            let res = match next {
                Some(ScriptedResponse::Image {
                    bytes,
                    content_type,
                }) => {
                    out.write_all(&bytes)
                        .await
                        .map_err(|e| OriginError::Upstream(e.to_string()))?;
                    Ok(FetchMeta {
                        content_type,
                        bytes: u64::try_from(bytes.len()).expect("len"),
                    })
                }
                Some(ScriptedResponse::PartialThenError { partial }) => {
                    drop(out.write_all(&partial).await);
                    Err(OriginError::Upstream("connection reset mid-stream".into()))
                }
                Some(ScriptedResponse::Error(err)) => Err(err),
                Some(ScriptedResponse::Gated {
                    started,
                    release,
                    finished,
                    bytes,
                }) => {
                    started.notify_one();
                    release.notified().await;
                    out.write_all(&bytes)
                        .await
                        .map_err(|e| OriginError::Upstream(e.to_string()))?;
                    finished.notify_one();
                    Ok(FetchMeta {
                        content_type: "image/jpeg".to_string(),
                        bytes: u64::try_from(bytes.len()).expect("len"),
                    })
                }
                #[allow(clippy::panic)]
                Some(ScriptedResponse::Panic(msg)) => {
                    self.in_flight_now.fetch_sub(1, Ordering::SeqCst);
                    panic!("{msg}");
                }
                None => Err(OriginError::Upstream("unexpected origin call".into())),
            };

            self.in_flight_now.fetch_sub(1, Ordering::SeqCst);
            res
        }
    }

    async fn test_db() -> (Db, i64) {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let acct = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'a@b.c', 0)",
        )
        .execute(db.pool())
        .await
        .expect("acct")
        .last_insert_rowid();
        (db, acct)
    }

    fn media(account_id: i64, key: &str) -> MediaRef {
        MediaRef {
            media_id: 1,
            account_id,
            provider: ProviderKind::Google,
            provider_key: key.to_string(),
            content_version: 1,
            width: Some(1920),
            height: Some(1080),
        }
    }

    fn test_config() -> CacheConfig {
        CacheConfig {
            ttl_secs: 60,
            grace_secs: 300,
            neg_ttl_secs: 30,
            max_bytes: 1024,
            max_object_bytes: 512,
        }
    }

    #[tokio::test]
    async fn miss_then_hit_serves_from_disk_with_one_origin_call() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("miss-hit");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Image {
            bytes: b"jpeg-payload-1".to_vec(),
            content_type: "image/jpeg".to_string(),
        }]));
        let cache = PassThroughCache::with_clock(
            db,
            origin.clone(),
            dir.path().to_path_buf(),
            test_config(),
            clock.clone(),
        );
        let item = media(acct, "MK1");

        let hit1 = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("miss");
        assert_eq!(hit1.status, CacheStatus::Miss);
        assert_eq!(hit1.age_secs, 0);
        assert_eq!(hit1.content_type, "image/jpeg");
        assert_eq!(std::fs::read(&hit1.path).expect("file"), b"jpeg-payload-1");

        clock.advance_secs(10);
        let hit2 = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("hit");
        assert_eq!(hit2.status, CacheStatus::Hit);
        assert_eq!(hit2.age_secs, 10);
        assert_eq!(hit2.path, hit1.path);
        assert_eq!(origin.calls(), 1);
    }

    #[tokio::test]
    async fn ttl_expiry_refetches_fresh_object() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("ttl-refetch");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let origin = Arc::new(ScriptedOrigin::new(vec![
            ScriptedResponse::Image {
                bytes: b"old-bytes".to_vec(),
                content_type: "image/jpeg".to_string(),
            },
            ScriptedResponse::Image {
                bytes: b"new-bytes-v2".to_vec(),
                content_type: "image/webp".to_string(),
            },
        ]));
        let cache = PassThroughCache::with_clock(
            db,
            origin.clone(),
            dir.path().to_path_buf(),
            test_config(),
            clock.clone(),
        );
        let item = media(acct, "MK_TTL");

        let h1 = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("first");
        assert_eq!(std::fs::read(&h1.path).expect("read"), b"old-bytes");

        clock.advance_secs(61); // past 60s ttl
        let h2 = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("refetch");
        assert_eq!(h2.status, CacheStatus::Miss);
        assert_eq!(h2.content_type, "image/webp");
        assert_ne!(h2.etag, h1.etag);
        assert_eq!(std::fs::read(&h2.path).expect("read"), b"new-bytes-v2");
        assert_eq!(origin.calls(), 2);
    }

    #[tokio::test]
    async fn etag_tracks_representation_bytes_and_content_type_across_hit_refresh_and_stale() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("etag-content");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let origin = Arc::new(ScriptedOrigin::new(vec![
            ScriptedResponse::Image {
                bytes: b"v1-bytes".to_vec(),
                content_type: "image/jpeg".to_string(),
            },
            // Same bytes and same content-type after TTL -> identical ETag.
            ScriptedResponse::Image {
                bytes: b"v1-bytes".to_vec(),
                content_type: "image/jpeg".to_string(),
            },
            // Different bytes, same content-type -> new ETag.
            ScriptedResponse::Image {
                bytes: b"v2-bytes-updated".to_vec(),
                content_type: "image/jpeg".to_string(),
            },
            // Same bytes as v2, different content-type -> new ETag.
            ScriptedResponse::Image {
                bytes: b"v2-bytes-updated".to_vec(),
                content_type: "image/webp".to_string(),
            },
            // Transient origin error inside grace -> STALE preserves v2/webp ETag.
            ScriptedResponse::Error(OriginError::Upstream("503".into())),
        ]));
        let cache = PassThroughCache::with_clock(
            db.clone(),
            origin.clone(),
            dir.path().to_path_buf(),
            test_config(),
            clock.clone(),
        );
        let item = media(acct, "MK_ETAG");

        let h1 = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("v1 miss");
        assert_ne!(h1.etag, h1.key, "ETag must not be hardcoded to cache key");
        let row1 = db
            .get_cache_entry(&h1.key)
            .await
            .expect("db get")
            .expect("row");
        assert_eq!(row1.etag.as_deref(), Some(h1.etag.as_str()));

        // Fresh HIT returns the exact same persisted ETag.
        clock.advance_secs(10);
        let h1_hit = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("v1 hit");
        assert_eq!(h1_hit.status, CacheStatus::Hit);
        assert_eq!(h1_hit.etag, h1.etag);

        // TTL expiry with identical bytes + content-type preserves ETag.
        clock.advance_secs(60);
        let h1_same = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("same refresh");
        assert_eq!(h1_same.status, CacheStatus::Miss);
        assert_eq!(h1_same.etag, h1.etag);

        // TTL expiry with updated bytes produces a new ETag.
        clock.advance_secs(61);
        let h2 = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("v2 bytes");
        assert_ne!(h2.etag, h1.etag);
        clock.advance_secs(5);
        let h2_hit = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("v2 hit");
        assert_eq!(h2_hit.status, CacheStatus::Hit);
        assert_eq!(h2_hit.etag, h2.etag);

        // TTL expiry with same bytes but changed Content-Type produces a new ETag.
        clock.advance_secs(60);
        let h3 = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("v2 webp");
        assert_ne!(h3.etag, h2.etag);
        assert_ne!(h3.etag, h1.etag);

        // Grace fallback preserves the cached representation's ETag.
        clock.advance_secs(90);
        let stale = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("stale");
        assert_eq!(stale.status, CacheStatus::Stale);
        assert_eq!(stale.etag, h3.etag);
        assert_eq!(origin.calls(), 5);
    }

    #[tokio::test]
    async fn grace_serves_stale_on_origin_error_and_stops_after_grace_expires() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("grace");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let origin = Arc::new(ScriptedOrigin::new(vec![
            ScriptedResponse::Image {
                bytes: b"good-photo".to_vec(),
                content_type: "image/jpeg".to_string(),
            },
            ScriptedResponse::Error(OriginError::Upstream("503 down".into())),
            ScriptedResponse::Error(OriginError::Upstream("still down".into())),
        ]));
        let cache = PassThroughCache::with_clock(
            db,
            origin.clone(),
            dir.path().to_path_buf(),
            test_config(),
            clock.clone(),
        );
        let item = media(acct, "MK_GRACE");

        cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("seed");

        // Past TTL (60s) but inside grace (60 + 300 = 360s).
        clock.advance_secs(120);
        let stale = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("stale served");
        assert_eq!(stale.status, CacheStatus::Stale);
        assert_eq!(stale.age_secs, 120);
        assert_eq!(std::fs::read(&stale.path).expect("read"), b"good-photo");

        // Past TTL + grace: origin error must propagate instead of serving stale.
        clock.advance_secs(300);
        let err = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect_err("beyond grace must fail");
        assert!(matches!(err, CacheError::Upstream(_)), "{err:?}");
        assert_eq!(origin.calls(), 3);
    }

    #[tokio::test]
    async fn failed_partial_oversize_and_bad_content_type_are_never_cached() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("bad-origin");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let origin = Arc::new(ScriptedOrigin::new(vec![
            ScriptedResponse::PartialThenError {
                partial: b"half-written".to_vec(),
            },
            ScriptedResponse::Image {
                bytes: vec![0xFF; 513], // 1 byte over 512 max_object_bytes
                content_type: "image/jpeg".to_string(),
            },
            ScriptedResponse::Image {
                bytes: b"<svg onload=alert(1)/>".to_vec(),
                content_type: "image/svg+xml".to_string(),
            },
            ScriptedResponse::Image {
                bytes: b"<html>hi</html>".to_vec(),
                content_type: "text/html".to_string(),
            },
            ScriptedResponse::Image {
                bytes: Vec::new(),
                content_type: "image/jpeg".to_string(),
            },
        ]));
        let cache = PassThroughCache::with_clock(
            db.clone(),
            origin,
            dir.path().to_path_buf(),
            test_config(),
            clock,
        );

        for (i, key) in ["PARTIAL", "OVERSIZE", "SVG", "HTML", "EMPTY"]
            .iter()
            .enumerate()
        {
            let res = cache.get_or_fetch(&media(acct, key), SizeBucket::P720).await;
            assert!(res.is_err(), "case {i} ({key}) must fail");
        }

        // Neither DB rows nor leftover committed/temp files may exist.
        assert!(db.list_cache_entries_lru().await.expect("list").is_empty());
        assert!(scan_cache_files(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn negative_cache_suppresses_repeated_404_until_neg_ttl() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("neg");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let origin = Arc::new(ScriptedOrigin::new(vec![
            ScriptedResponse::Error(OriginError::NotFound),
            ScriptedResponse::Image {
                bytes: b"appeared-later".to_vec(),
                content_type: "image/jpeg".to_string(),
            },
        ]));
        let cache = PassThroughCache::with_clock(
            db,
            origin.clone(),
            dir.path().to_path_buf(),
            test_config(),
            clock.clone(),
        );
        let item = media(acct, "MK_404");

        assert!(matches!(
            cache.get_or_fetch(&item, SizeBucket::P1080).await,
            Err(CacheError::NotFound)
        ));
        assert_eq!(origin.calls(), 1);

        // Within 30s neg_ttl: still NotFound without hitting origin again.
        clock.advance_secs(15);
        assert!(matches!(
            cache.get_or_fetch(&item, SizeBucket::P1080).await,
            Err(CacheError::NotFound)
        ));
        assert_eq!(origin.calls(), 1);

        // Past 30s neg_ttl: retries origin and caches positive hit.
        clock.advance_secs(20);
        let hit = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("now present");
        assert_eq!(hit.status, CacheStatus::Miss);
        assert_eq!(origin.calls(), 2);
    }

    #[tokio::test]
    async fn last_access_bump_is_throttled_to_once_per_hour() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("touch");
        let start = 1_700_000_000_000;
        let clock = Arc::new(ManualClock::new(start));
        let mut cfg = test_config();
        cfg.ttl_secs = 24 * 3600;
        let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Image {
            bytes: b"photo".to_vec(),
            content_type: "image/jpeg".to_string(),
        }]));
        let cache = PassThroughCache::with_clock(
            db.clone(),
            origin,
            dir.path().to_path_buf(),
            cfg,
            clock.clone(),
        );
        let item = media(acct, "MK_TOUCH");
        let key = cache_key(&item, SizeBucket::P1080);

        cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("seed");
        assert_eq!(
            db.get_cache_entry(&key).await.expect("get").expect("some").last_access,
            start
        );

        // +30 min: throttled, DB last_access unchanged.
        clock.advance_secs(1800);
        cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("hit 1");
        assert_eq!(
            db.get_cache_entry(&key).await.expect("get").expect("some").last_access,
            start
        );

        // +31 min (total 61 min): bumped.
        clock.advance_secs(1860);
        cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("hit 2");
        assert_eq!(
            db.get_cache_entry(&key).await.expect("get").expect("some").last_access,
            start + 3660 * 1000
        );
    }

    #[tokio::test]
    async fn missing_file_on_disk_is_treated_as_miss() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("missing-file");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let origin = Arc::new(ScriptedOrigin::new(vec![
            ScriptedResponse::Image {
                bytes: b"first".to_vec(),
                content_type: "image/jpeg".to_string(),
            },
            ScriptedResponse::Image {
                bytes: b"rebuilt".to_vec(),
                content_type: "image/jpeg".to_string(),
            },
        ]));
        let cache = PassThroughCache::with_clock(
            db,
            origin.clone(),
            dir.path().to_path_buf(),
            test_config(),
            clock,
        );
        let item = media(acct, "MK_VANISH");
        let h1 = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("first");
        std::fs::remove_file(&h1.path).expect("unlink");

        let h2 = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("refetch");
        assert_eq!(h2.status, CacheStatus::Miss);
        assert_eq!(std::fs::read(&h2.path).expect("read"), b"rebuilt");
        assert_eq!(origin.calls(), 2);
    }

    #[tokio::test]
    async fn gc_evicts_expired_lru_and_orphans() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("gc");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let cfg = CacheConfig {
            ttl_secs: 60,
            grace_secs: 60,
            neg_ttl_secs: 30,
            max_bytes: 250, // fits 2 items of 100 bytes, not 3
            max_object_bytes: 200,
        };
        let origin = Arc::new(ScriptedOrigin::new(vec![
            ScriptedResponse::Image {
                bytes: vec![1u8; 100],
                content_type: "image/jpeg".to_string(),
            },
            ScriptedResponse::Image {
                bytes: vec![2u8; 100],
                content_type: "image/jpeg".to_string(),
            },
            ScriptedResponse::Image {
                bytes: vec![3u8; 100],
                content_type: "image/jpeg".to_string(),
            },
            ScriptedResponse::Image {
                bytes: vec![4u8; 100],
                content_type: "image/jpeg".to_string(),
            },
        ]));
        let cache = PassThroughCache::with_clock(
            db.clone(),
            origin,
            dir.path().to_path_buf(),
            cfg,
            clock.clone(),
        );

        // Item 0: will be expired (> ttl + grace = 120s).
        let h0 = cache
            .get_or_fetch(&media(acct, "EXPIRED"), SizeBucket::P1080)
            .await
            .expect("0");
        clock.advance_secs(130);

        // Items 1, 2, 3: 300 bytes total > 250 cap; item 1 is LRU and gets evicted.
        let h1 = cache
            .get_or_fetch(&media(acct, "LRU_OLDEST"), SizeBucket::P1080)
            .await
            .expect("1");
        clock.advance_secs(1);
        let h2 = cache
            .get_or_fetch(&media(acct, "KEEP_A"), SizeBucket::P1080)
            .await
            .expect("2");
        clock.advance_secs(1);
        let h3 = cache
            .get_or_fetch(&media(acct, "KEEP_B"), SizeBucket::P1080)
            .await
            .expect("3");

        // Drop an orphan file with no DB row and a leftover .tmp file.
        let orphan_dir = dir.path().join("aa").join("bb");
        std::fs::create_dir_all(&orphan_dir).expect("mkdir");
        let orphan = orphan_dir.join(format!("{}.jpg", "a".repeat(64)));
        std::fs::write(&orphan, b"orphan-data").expect("orphan");
        let stale_tmp = dir.path().join(TMP_DIR_NAME).join("tmp-orphan.part");
        std::fs::write(&stale_tmp, b"partial").expect("tmp");

        let report = cache.gc().await.expect("gc");
        assert_eq!(report.expired_removed, 1);
        assert_eq!(report.lru_evicted, 1);
        assert_eq!(report.orphans_removed, 2);
        assert_eq!(report.bytes_remaining, 200);
        assert!(!h0.path.exists());
        assert!(!h1.path.exists());
        assert!(h2.path.exists());
        assert!(h3.path.exists());
        assert!(!orphan.exists());
        assert!(!stale_tmp.exists());
    }

    #[tokio::test]
    async fn concurrent_misses_coalesce_to_one_origin_call() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("coalesce");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let finished = Arc::new(Notify::new());
        let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Gated {
            started: started.clone(),
            release: release.clone(),
            finished: finished.clone(),
            bytes: b"shared-jpeg".to_vec(),
        }]));
        let cache = PassThroughCache::with_clock(
            db,
            origin.clone(),
            dir.path().to_path_buf(),
            test_config(),
            clock,
        );
        let item = media(acct, "MK_RACE");

        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = cache.clone();
            let it = item.clone();
            handles.push(tokio::spawn(async move {
                c.get_or_fetch(&it, SizeBucket::P1080).await
            }));
        }

        // Wait until the single-flight task has entered origin, then let all
        // remaining tasks park on the watch before releasing.
        started.notified().await;
        tokio::task::yield_now().await;
        release.notify_one();

        for h in handles {
            let hit = h.await.expect("join").expect("hit");
            assert_eq!(std::fs::read(&hit.path).expect("read"), b"shared-jpeg");
        }
        assert_eq!(origin.calls(), 1);
    }

    #[tokio::test]
    async fn leader_disconnect_does_not_cancel_background_fetch() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("disconnect");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let finished = Arc::new(Notify::new());
        let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Gated {
            started: started.clone(),
            release: release.clone(),
            finished: finished.clone(),
            bytes: b"survived-disconnect".to_vec(),
        }]));
        let cache = PassThroughCache::with_clock(
            db,
            origin.clone(),
            dir.path().to_path_buf(),
            test_config(),
            clock,
        );
        let item = media(acct, "MK_DROP");

        // Leader starts fetch and then disconnects (task aborted) while origin
        // is still streaming.
        let leader = {
            let c = cache.clone();
            let it = item.clone();
            tokio::spawn(async move { c.get_or_fetch(&it, SizeBucket::P1080).await })
        };
        started.notified().await;
        leader.abort();
        assert!(leader.await.expect_err("aborted leader").is_cancelled());

        // Release origin; cache-owned task must still commit to disk + DB.
        release.notify_one();
        finished.notified().await;

        // Next caller observes the committed entry (either coalescing on commit
        // or immediate HIT) with still exactly 1 origin call total.
        let mut hit = None;
        for _ in 0..20 {
            let h = cache
                .get_or_fetch(&item, SizeBucket::P1080)
                .await
                .expect("after disconnect");
            if h.status == CacheStatus::Hit || h.status == CacheStatus::Miss {
                hit = Some(h);
                break;
            }
        }
        let hit = hit.expect("committed");
        assert_eq!(std::fs::read(&hit.path).expect("read"), b"survived-disconnect");
        assert_eq!(origin.calls(), 1);

        // Follow-up request is a guaranteed HIT.
        let hit2 = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("hit2");
        assert_eq!(hit2.status, CacheStatus::Hit);
        assert_eq!(origin.calls(), 1);
    }

    #[tokio::test]
    async fn path_traversal_in_db_entry_is_rejected_and_refetched() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("traversal");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Image {
            bytes: b"safe-image".to_vec(),
            content_type: "image/jpeg".to_string(),
        }]));
        let cache = PassThroughCache::with_clock(
            db.clone(),
            origin.clone(),
            dir.path().to_path_buf(),
            test_config(),
            clock,
        );
        let item = media(acct, "MK_EVIL");
        let key = cache_key(&item, SizeBucket::P1080);

        // Simulate a tampered DB row pointing outside cache_dir.
        db.upsert_cache_entry(&CacheEntry {
            key: key.clone(),
            account_id: Some(acct),
            path: Some("../../etc/passwd".to_string()),
            bytes: 100,
            content_type: Some("image/jpeg".to_string()),
            etag: None,
            fetched_at: 1_700_000_000_000,
            last_access: 1_700_000_000_000,
        })
        .await
        .expect("poison row");

        let hit = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("recovered safely");
        assert!(hit.path.starts_with(dir.path()));
        assert_eq!(std::fs::read(&hit.path).expect("read"), b"safe-image");
        assert_eq!(origin.calls(), 1);
    }

    #[tokio::test]
    async fn prefetch_bounds_concurrency_to_semaphore_limit() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("prefetch");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let s1 = Arc::new(Notify::new());
        let r1 = Arc::new(Notify::new());
        let f1 = Arc::new(Notify::new());
        let s2 = Arc::new(Notify::new());
        let r2 = Arc::new(Notify::new());
        let f2 = Arc::new(Notify::new());
        let origin = Arc::new(ScriptedOrigin::new(vec![
            ScriptedResponse::Gated {
                started: s1.clone(),
                release: r1.clone(),
                finished: f1.clone(),
                bytes: b"p1".to_vec(),
            },
            ScriptedResponse::Gated {
                started: s2.clone(),
                release: r2.clone(),
                finished: f2.clone(),
                bytes: b"p2".to_vec(),
            },
        ]));
        let cache = PassThroughCache::with_clock(
            db,
            origin.clone(),
            dir.path().to_path_buf(),
            test_config(),
            clock,
        );

        // Submit 4 items; only 2 permits exist so the extra 2 are shed immediately.
        cache.prefetch(vec![
            (media(acct, "P1"), SizeBucket::P720),
            (media(acct, "P2"), SizeBucket::P720),
            (media(acct, "P3"), SizeBucket::P720),
            (media(acct, "P4"), SizeBucket::P720),
        ]);
        s1.notified().await;
        s2.notified().await;
        assert_eq!(origin.max_concurrent.load(Ordering::SeqCst), 2);
        assert_eq!(origin.calls(), 2);
        r1.notify_one();
        r2.notify_one();
        f1.notified().await;
        f2.notified().await;
    }

    #[tokio::test]
    async fn shutdown_drains_in_flight_prefetch_and_blocks_new_prefetches() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("shutdown-drain");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let finished = Arc::new(Notify::new());
        let origin = Arc::new(ScriptedOrigin::new(vec![
            ScriptedResponse::Gated {
                started: started.clone(),
                release: release.clone(),
                finished: finished.clone(),
                bytes: b"drained-prefetch".to_vec(),
            },
            ScriptedResponse::Image {
                bytes: b"should-not-be-fetched".to_vec(),
                content_type: "image/jpeg".to_string(),
            },
        ]));
        let cache = PassThroughCache::with_clock(
            db.clone(),
            origin.clone(),
            dir.path().to_path_buf(),
            test_config(),
            clock,
        );

        let p1 = media(acct, "DRAIN_P1");
        let p2 = media(acct, "DRAIN_P2");
        cache.prefetch(vec![(p1.clone(), SizeBucket::P720)]);
        started.notified().await;

        // Once shutdown begins, new prefetches are shed immediately.
        cache.begin_shutdown();
        assert!(cache.is_shutting_down());
        cache.prefetch(vec![(p2, SizeBucket::P720)]);
        tokio::task::yield_now().await;
        assert_eq!(origin.calls(), 1);

        let drain_handle = {
            let c = cache.clone();
            tokio::spawn(async move { c.drain(Duration::from_secs(5)).await })
        };
        tokio::task::yield_now().await;

        release.notify_one();
        let report = drain_handle.await.expect("drain join");
        assert!(!report.timed_out);
        assert_eq!(report.aborted, 0);
        assert_eq!(report.panicked, 0);
        assert!(report.completed >= 2, "expected prefetch + fetch completion");
        assert_eq!(origin.calls(), 1);

        let key = cache_key(&p1, SizeBucket::P720);
        assert!(
            db.get_cache_entry(&key)
                .await
                .expect("db get")
                .is_some(),
            "drained prefetch must commit DB entry"
        );
    }

    #[tokio::test]
    async fn shutdown_aborts_stuck_fetch_on_deadline_expiry_and_clears_in_flight() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("shutdown-timeout");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let finished = Arc::new(Notify::new());
        let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Gated {
            started: started.clone(),
            release,
            finished,
            bytes: b"never-finishes".to_vec(),
        }]));
        let cache = PassThroughCache::with_clock(
            db,
            origin,
            dir.path().to_path_buf(),
            test_config(),
            clock,
        );

        let item = media(acct, "STUCK");
        cache.prefetch(vec![(item, SizeBucket::P1080)]);
        started.notified().await;
        assert_eq!(cache.snapshot_active_keys().len(), 1);

        // Pause Tokio time after SQLite setup and fetch start so the 10s drain
        // deadline completes instantaneously and deterministically.
        tokio::time::pause();
        let report = cache.drain(Duration::from_secs(10)).await;
        assert!(report.timed_out, "drain must time out on stuck fetch");
        assert!(report.aborted >= 1, "stuck tasks must be aborted");
        assert_eq!(report.panicked, 0);
        assert!(
            cache.snapshot_active_keys().is_empty(),
            "InFlightGuard must clear active keys on abort"
        );
    }

    #[tokio::test]
    async fn panicking_background_fetch_is_observed_as_join_error_and_recovers() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("panic-join-err");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let origin = Arc::new(ScriptedOrigin::new(vec![
            ScriptedResponse::Panic("simulated origin panic"),
            ScriptedResponse::Image {
                bytes: b"recovered-after-panic".to_vec(),
                content_type: "image/jpeg".to_string(),
            },
        ]));
        let cache = PassThroughCache::with_clock(
            db,
            origin.clone(),
            dir.path().to_path_buf(),
            test_config(),
            clock,
        );
        let item = media(acct, "PANIC_KEY");

        let err = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect_err("panicking fetch must return internal error");
        assert!(matches!(err, CacheError::Internal(_)), "{err:?}");
        assert!(
            cache.snapshot_active_keys().is_empty(),
            "InFlightGuard must release key after panic"
        );

        // Subsequent fetch for the same key must succeed cleanly.
        let hit = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("recovery fetch");
        assert_eq!(hit.status, CacheStatus::Miss);
        assert_eq!(
            std::fs::read(&hit.path).expect("read"),
            b"recovered-after-panic"
        );

        let report = cache.drain(Duration::from_secs(5)).await;
        assert!(!report.timed_out);
        assert_eq!(
            cache.panicked_task_count(),
            1,
            "panicked fetch task must be observed via JoinError"
        );
        assert_eq!(origin.calls(), 2);
    }

    #[tokio::test]
    async fn rename_error_cleans_up_temp_file_asynchronously() {
        let (db, acct) = test_db().await;
        let dir = TestDir::new("rename-err");
        let clock = Arc::new(ManualClock::new(1_700_000_000_000));
        let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Image {
            bytes: b"valid-image-bytes".to_vec(),
            content_type: "image/jpeg".to_string(),
        }]));
        let cache = PassThroughCache::with_clock(
            db,
            origin,
            dir.path().to_path_buf(),
            test_config(),
            clock,
        );
        let item = media(acct, "RENAME_FAIL");
        let key = cache_key(&item, SizeBucket::P1080);
        let rel = rel_path_for_key(&key).expect("rel");
        let final_path = dir.path().join(rel);
        // Place a non-empty directory at `final_path` so `tokio::fs::rename` fails.
        std::fs::create_dir_all(final_path.join("blocker")).expect("mkdir blocker");

        let err = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect_err("rename over directory must fail");
        assert!(matches!(err, CacheError::Internal(_)), "{err:?}");

        // Temp file must have been removed asynchronously before returning.
        let tmp_dir = dir.path().join(TMP_DIR_NAME);
        let leftover_tmps: Vec<_> = std::fs::read_dir(&tmp_dir)
            .expect("read tmp dir")
            .flatten()
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "no temp files may remain after rename failure: {leftover_tmps:?}"
        );
    }

    #[test]
    fn resolve_entry_path_rejects_escapes() {
        let base = Path::new("/var/lib/lumen/cache");
        assert!(resolve_entry_path(base, "ab/cd/file.jpg").is_ok());
        assert!(resolve_entry_path(base, "").is_err());
        assert!(resolve_entry_path(base, "/etc/passwd").is_err());
        assert!(resolve_entry_path(base, "../secret.key").is_err());
        assert!(resolve_entry_path(base, "ab/../../secret.key").is_err());
        assert!(resolve_entry_path(base, "./ab/cd/file.jpg").is_err());
    }
}
