//! Shared cache state (`Inner`), background-task tracking, and guards.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinError, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::config::CacheConfig;
use crate::db::Db;
use crate::providers::ImageOrigin;

use super::lock::CacheLock;
use super::types::{CacheDrainReport, Clock, CommittedObject, SharedFetchError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TaskKind {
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
    /// Cancelled when draining starts so new prefetches are shed immediately.
    pub(super) shutdown_token: CancellationToken,
    /// Tracked background fetch and prefetch tasks so panics are observed via
    /// `JoinError` and shutdown can drain or abort remaining tasks. Mutex is
    /// never held across an `.await`.
    pub(super) tasks: Mutex<JoinSet<TaskKind>>,
    /// Total panics observed across background cache tasks.
    pub(super) panicked_tasks: AtomicUsize,
    /// Shared advisory lock on `<cache_dir>/.lumen-cache.lock`, held for the
    /// lifetime of this cache so offline `lumen cache gc` refuses to race a
    /// running server.
    pub(super) _dir_lock: Option<CacheLock>,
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
