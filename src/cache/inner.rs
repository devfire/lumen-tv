//! Shared cache state (`Inner`), background-task tracking, and guards.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{OnceCell, Semaphore, watch};
use tokio::task::{JoinError, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::config::CacheConfig;
use crate::db::Db;
use crate::providers::ImageOrigin;

use super::gc::{GcReport, GcScope, gc_impl};
use super::lock::CacheLock;
use super::types::{CacheDrainReport, Clock, CommittedObject, MaintenanceError, SharedFetchError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TaskKind {
    Fetch,
    Prefetch,
    Gc,
}

impl TaskKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Fetch => "fetch",
            Self::Prefetch => "prefetch",
            Self::Gc => "gc",
        }
    }
}

pub(super) type InFlightResult = Result<CommittedObject, SharedFetchError>;
pub(super) type InFlightMap = Mutex<HashMap<String, watch::Receiver<Option<InFlightResult>>>>;

pub(super) struct Inner {
    pub(super) db: Db,
    pub(super) origin: Arc<dyn ImageOrigin>,
    pub(super) cache_dir: PathBuf,
    pub(super) config: CacheConfig,
    pub(super) clock: Arc<dyn Clock>,
    /// Active single-flight downloads keyed by cache key. Mutex is never held
    /// across an `.await`.
    pub(super) in_flight: InFlightMap,
    /// Bounds concurrent background prefetches (permits acquired before spawn).
    pub(super) prefetch_sem: Arc<Semaphore>,
    /// Bounds concurrent outbound origin downloads and open `.tmp` files across
    /// both on-demand misses and prefetches.
    pub(super) fetch_sem: Arc<Semaphore>,
    /// Cancelled when draining starts so new prefetches are shed immediately.
    pub(super) shutdown_token: CancellationToken,
    /// Tracked background fetch and prefetch tasks so panics are observed via
    /// `JoinError` and shutdown can drain or abort remaining tasks. Mutex is
    /// never held across an `.await`.
    pub(super) tasks: Mutex<JoinSet<TaskKind>>,
    /// Total panics observed across background cache tasks.
    pub(super) panicked_tasks: AtomicUsize,
    /// Approximate total bytes of positive cached files on disk. Lazily seeded
    /// from `db.cache_summary()` before the first commit and resynchronized to
    /// `report.bytes_remaining` after every `gc()` run.
    pub(super) approx_bytes: AtomicU64,
    /// Ensures `approx_bytes` is seeded from SQLite at most once.
    pub(super) approx_bytes_seeded: OnceCell<()>,
    /// Single-flight flag preventing concurrent threshold-triggered background
    /// GC tasks from piling up while over `config.max_bytes`.
    pub(super) gc_scheduled: AtomicBool,
    /// Serializes all in-process `gc()` executions (periodic janitor,
    /// threshold-triggered background GC, and explicit `cache.gc()` calls).
    pub(super) gc_lock: tokio::sync::Mutex<()>,
    /// Exclusive advisory lock on `<cache_dir>/.lumen-cache.lock`, held for the
    /// lifetime of this cache so neither a second `lumen serve` nor offline
    /// `lumen cache gc` can race on the same cache directory.
    pub(super) _dir_lock: CacheLock,
}

impl Inner {
    pub(super) fn observe_join_result(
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

    pub(super) fn reap_finished_tasks(&self) {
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

    pub(super) fn spawn_task<F>(&self, kind: TaskKind, fut: F)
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

    pub(super) fn take_pending_tasks(&self) -> JoinSet<TaskKind> {
        match self.tasks.lock() {
            Ok(mut set) => std::mem::take(&mut *set),
            Err(_) => {
                tracing::error!("cache background task set lock poisoned during drain");
                JoinSet::new()
            }
        }
    }

    pub(super) fn has_pending_tasks(&self) -> bool {
        self.tasks
            .lock()
            .map(|set| !set.is_empty())
            .unwrap_or(false)
    }

    pub(super) async fn ensure_approx_bytes_seeded(&self) {
        // Error is already logged inside the initializer; leave the cell unset
        // so a subsequent commit retries seeding after a transient DB error.
        if self
            .approx_bytes_seeded
            .get_or_try_init(|| async {
                match self.db.cache_summary().await {
                    Ok(summary) => {
                        let total = u64::try_from(summary.total_bytes).unwrap_or(0);
                        self.approx_bytes.store(total, Ordering::SeqCst);
                        Ok(())
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "failed seeding approximate cache bytes from db"
                        );
                        Err(())
                    }
                }
            })
            .await
            .is_err()
        {
            tracing::debug!("deferring approximate cache byte seed after db error");
        }
    }

    pub(super) fn adjust_approx_bytes(&self, added: u64, removed: u64) -> u64 {
        // Closure always returns `Some`, so `try_update` always succeeds.
        let mut updated = 0;
        let res = self
            .approx_bytes
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                let next = cur.saturating_add(added).saturating_sub(removed);
                updated = next;
                Some(next)
            });
        debug_assert!(res.is_ok());
        updated
    }

    pub(super) fn subtract_approx_bytes(&self, removed: u64) {
        if removed == 0 {
            return;
        }
        // Closure always returns `Some`, so `try_update` always succeeds.
        let res = self
            .approx_bytes
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                Some(cur.saturating_sub(removed))
            });
        debug_assert!(res.is_ok());
    }

    pub(super) fn snapshot_active_keys(&self) -> HashSet<String> {
        self.in_flight
            .lock()
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub(super) async fn run_gc(&self) -> Result<GcReport, MaintenanceError> {
        let _gc_guard = self.gc_lock.lock().await;
        let active_keys = self.snapshot_active_keys();
        let report = gc_impl(GcScope {
            db: &self.db,
            cache_dir: &self.cache_dir,
            config: &self.config,
            clock: self.clock.as_ref(),
            active_keys: &active_keys,
            in_flight: Some(&self.in_flight),
            orphan_min_age: None,
        })
        .await?;
        self.approx_bytes
            .store(report.bytes_remaining, Ordering::SeqCst);
        // `Err` only means the cell was already initialized by an earlier commit or GC.
        drop(self.approx_bytes_seeded.set(()));
        Ok(report)
    }

    /// Schedule a single-flight background GC task if `approx_bytes` exceeds
    /// `config.max_bytes` and shutdown has not started.
    pub(super) fn maybe_trigger_budget_gc(self: &Arc<Self>) {
        if self.shutdown_token.is_cancelled() {
            return;
        }
        if self
            .gc_scheduled
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let inner = Arc::clone(self);
        let guard = GcScheduledGuard {
            inner: Arc::clone(&inner),
        };
        self.spawn_task(TaskKind::Gc, async move {
            let _guard = guard;
            match inner.run_gc().await {
                Ok(report) => {
                    tracing::debug!(
                        expired = report.expired_removed,
                        ineligible = report.ineligible_removed,
                        missing = report.missing_file_removed,
                        lru = report.lru_evicted,
                        orphans = report.orphans_removed,
                        freed_bytes = report.bytes_freed,
                        remaining_bytes = report.bytes_remaining,
                        "budget-triggered background cache gc finished"
                    );
                }
                Err(err) => {
                    tracing::warn!(error = %err, "budget-triggered background cache gc failed");
                }
            }
        });
    }
}

/// Ensures `gc_scheduled` is always cleared even if the background GC task
/// panics or is aborted during shutdown.
struct GcScheduledGuard {
    inner: Arc<Inner>,
}

impl Drop for GcScheduledGuard {
    fn drop(&mut self) {
        self.inner.gc_scheduled.store(false, Ordering::Release);
    }
}

/// Ensures an in-flight map entry is always removed even if the spawned task
/// panics before completion.
pub(super) struct InFlightGuard {
    pub(super) inner: Arc<Inner>,
    pub(super) key: String,
    pub(super) armed: bool,
}

impl InFlightGuard {
    pub(super) fn release(&mut self) {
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
