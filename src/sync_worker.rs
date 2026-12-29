//! Periodic and on-demand background sync worker (+ periodic cache janitor).
//!
//! Design:
//! - Per-account async lock (`tokio::sync::Mutex`) is acquired *before*
//!   spawning, preventing overlapping syncs for the same account and strictly
//!   bounding spawned sync tasks to at most one per linked account.
//! - Concurrency across accounts is bounded by a semaphore (`MAX_CONCURRENT_SYNCS`).
//!   Single-account on-demand triggers acquire a permit non-blockingly (returning
//!   [`TriggerOutcome::Busy`] when saturated), while batch/periodic dispatches
//!   acquire immediately up to the cap and allow remaining locked accounts to wait
//!   cancellably for a permit so accounts beyond `MAX_CONCURRENT_SYNCS` are never
//!   starved.
//! - Periodic scheduler and cache janitor tasks hold only a `Weak` reference to
//!   worker internals (never a strong `Arc` across `.await`) so dropping a
//!   [`SyncWorker`] without calling [`SyncWorker::shutdown_until`] breaks cleanly
//!   and lets `JoinSet`'s abort-on-drop fire.
//! - Periodic ticks sleep with cancellable jitter (`tokio::select!` against
//!   the shared [`CancellationToken`]) so shutdown is never delayed by a sleep.
//! - All background tasks (scheduler, per-account sync runs, optional cache
//!   janitor) live in a tracked [`JoinSet`] so panics are surfaced via
//!   [`JoinError`] and shutdown drains cleanly under a shared deadline before
//!   aborting as a last resort.

mod inner;
mod syncer;
mod types;

#[cfg(test)]
mod tests;

pub use syncer::{
    AccountSyncer, AmazonAccountSyncer, FixedJitter, GoogleAccountSyncer, JitterSource,
    MultiProviderAccountSyncer, RandomJitter,
};
pub use types::{
    DEFAULT_CACHE_GC_INTERVAL, SyncDrainReport, TriggerAllSummary, TriggerError, TriggerOutcome,
};

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::cache::{Clock, PassThroughCache, SystemClock};
use crate::db::Db;

use inner::{Dispatch, Inner};
use types::{PermitAcquisition, WorkerTaskKind};

/// Maximum simultaneous account sync tasks.
const MAX_CONCURRENT_SYNCS: usize = 4;
/// Upper bound on the jitter added to the periodic sync interval.
const MAX_JITTER: Duration = Duration::from_secs(300);

/// Background library sync coordinator with per-account locking, jittered
/// periodic ticks, on-demand triggers, optional periodic cache janitor, and
/// deadline-bounded graceful shutdown.
#[derive(Clone)]
pub struct SyncWorker {
    inner: Arc<Inner>,
}

impl SyncWorker {
    pub fn new(db: Db, syncer: Arc<dyn AccountSyncer>, interval: Duration) -> Self {
        Self::with_jitter(db, syncer, interval, Arc::new(RandomJitter))
    }

    pub fn with_jitter(
        db: Db,
        syncer: Arc<dyn AccountSyncer>,
        interval: Duration,
        jitter: Arc<dyn JitterSource>,
    ) -> Self {
        Self::with_jitter_and_clock(db, syncer, interval, jitter, Arc::new(SystemClock))
    }

    pub fn with_clock(
        db: Db,
        syncer: Arc<dyn AccountSyncer>,
        interval: Duration,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::with_jitter_and_clock(db, syncer, interval, Arc::new(RandomJitter), clock)
    }

    pub fn with_jitter_and_clock(
        db: Db,
        syncer: Arc<dyn AccountSyncer>,
        interval: Duration,
        jitter: Arc<dyn JitterSource>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                db,
                syncer,
                interval: interval.max(Duration::from_secs(1)),
                jitter,
                clock,
                schedule_changed: Arc::new(Notify::new()),
                shutdown: CancellationToken::new(),
                account_locks: Mutex::new(HashMap::new()),
                pending_reruns: Arc::new(Mutex::new(HashSet::new())),
                concurrency_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SYNCS)),
                tasks: Mutex::new(JoinSet::new()),
                scheduler_started: AtomicBool::new(false),
                janitor_started: AtomicBool::new(false),
                panicked_tasks: AtomicUsize::new(0),
            }),
        }
    }

    /// Wake the periodic scheduler so it reloads accounts and recomputes
    /// the next due time (e.g. after a resync-interval change).
    pub fn notify_schedule_changed(&self) {
        self.inner.schedule_changed.notify_one();
    }

    /// Configured server-default periodic interval: the tick length when no
    /// account sets a shorter interval, and the fallback effective interval
    /// for accounts inheriting it (Settings page shows this value).
    pub fn default_interval(&self) -> Duration {
        self.inner.interval
    }

    pub fn start_periodic(&self) {
        if self
            .inner
            .scheduler_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let weak = Arc::downgrade(&self.inner);
        let shutdown = self.inner.shutdown.clone();
        if !self.inner.spawn_tracked(async move {
            loop {
                // Load accounts before computing any sleep (including the
                // first), dispatch what is already due, then sleep only
                // until the earliest next due time.
                let Some(inner) = weak.upgrade() else {
                    tracing::debug!("periodic sync scheduler exiting: worker dropped");
                    break;
                };
                let db = inner.db.clone();
                let clock = Arc::clone(&inner.clock);
                let schedule_changed = Arc::clone(&inner.schedule_changed);
                let fallback_delay = inner.interval;
                drop(inner);

                let accounts = match db.list_accounts().await {
                    Ok(accounts) => accounts,
                    Err(err) => {
                        tracing::warn!(error = %err, "periodic sync tick failed to list accounts");
                        tokio::select! {
                            biased;
                            () = shutdown.cancelled() => break,
                            () = schedule_changed.notified() => continue,
                            () = tokio::time::sleep(fallback_delay) => continue,
                        }
                    }
                };
                let Some(inner) = weak.upgrade() else {
                    tracing::debug!("periodic sync scheduler exiting: worker dropped");
                    break;
                };
                match inner.dispatch_accounts(&accounts, Dispatch::DueAt(clock.now_ms())) {
                    Ok(summary) => {
                        tracing::debug!(
                            started = summary.started,
                            already_running = summary.already_running,
                            skipped_needs_relink = summary.skipped_needs_relink,
                            skipped_not_due = summary.skipped_not_due,
                            busy = summary.busy,
                            "periodic sync tick dispatched"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "periodic sync tick failed to dispatch");
                    }
                }
                if shutdown.is_cancelled() {
                    break;
                }
                let delay = inner.next_sleep_duration(&accounts, clock.now_ms());
                // Drop strong Arc before awaiting so dropping SyncWorker breaks
                // cleanly with no Inner -> JoinSet -> task -> Arc<Inner> cycle.
                drop(inner);

                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => {
                        tracing::debug!("periodic sync scheduler exiting on shutdown");
                        break;
                    }
                    () = schedule_changed.notified() => {}
                    () = tokio::time::sleep(delay) => {}
                }
                if shutdown.is_cancelled() {
                    break;
                }
            }
            WorkerTaskKind::Scheduler
        }) {
            self.inner.scheduler_started.store(false, Ordering::SeqCst);
        }
    }

    /// Start the periodic disk-cache janitor (every `interval`).
    /// Idempotent and drained under the same shutdown token and deadline.
    pub fn start_cache_janitor(&self, cache: PassThroughCache, interval: Duration) {
        if self
            .inner
            .janitor_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let interval = interval.max(Duration::from_secs(1));
        let weak = Arc::downgrade(&self.inner);
        let shutdown = self.inner.shutdown.clone();
        if !self.inner.spawn_tracked(async move {
            loop {
                if weak.strong_count() == 0 {
                    tracing::debug!("periodic cache janitor exiting: worker dropped");
                    break;
                }
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => {
                        tracing::debug!("periodic cache janitor exiting on shutdown");
                        break;
                    }
                    () = tokio::time::sleep(interval) => {}
                }
                if shutdown.is_cancelled() || weak.strong_count() == 0 {
                    break;
                }
                match cache.gc().await {
                    Ok(report) => {
                        tracing::debug!(
                            expired = report.expired_removed,
                            ineligible = report.ineligible_removed,
                            missing = report.missing_file_removed,
                            lru = report.lru_evicted,
                            orphans = report.orphans_removed,
                            freed_bytes = report.bytes_freed,
                            remaining_bytes = report.bytes_remaining,
                            "periodic cache gc finished"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "periodic cache gc failed");
                    }
                }
            }
            WorkerTaskKind::CacheJanitor
        }) {
            self.inner.janitor_started.store(false, Ordering::SeqCst);
        }
    }

    /// Trigger an immediate background sync for a specific account id.
    /// Returns [`TriggerError::NotFound`] if the account does not exist.
    pub async fn trigger_account(&self, account_id: i64) -> Result<TriggerOutcome, TriggerError> {
        if self.inner.shutdown.is_cancelled() {
            return Ok(TriggerOutcome::ShuttingDown);
        }
        if self.inner.db.get_account(account_id).await?.is_none() {
            self.inner.remove_idle_account_lock(account_id);
            return Err(TriggerError::NotFound);
        }
        self.inner
            .spawn_account_sync(account_id, PermitAcquisition::Immediate)
    }

    /// Atomically transition `account_id` to `needs_resync` (while holding its
    /// per-account lock so an in-flight sync is never disrupted) and start an
    /// immediate background full resync.
    pub async fn trigger_account_resync(
        &self,
        account_id: i64,
    ) -> Result<TriggerOutcome, TriggerError> {
        if self.inner.shutdown.is_cancelled() {
            return Ok(TriggerOutcome::ShuttingDown);
        }
        if self.inner.db.get_account(account_id).await?.is_none() {
            self.inner.remove_idle_account_lock(account_id);
            return Err(TriggerError::NotFound);
        }
        match self
            .inner
            .acquire_account_sync_guard(account_id, PermitAcquisition::Immediate)?
        {
            Ok(acquired) => {
                self.inner.db.request_resync(account_id).await?;
                Ok(self.inner.spawn_locked_account_sync(account_id, acquired))
            }
            Err(outcome) => Ok(outcome),
        }
    }

    /// Trigger a background sync after linking or relinking `account_id`. If
    /// an older sync is already in flight for this account, queues one
    /// follow-up run (`TriggerOutcome::Queued`) so the fresh credentials sync
    /// immediately once the stale run finishes.
    pub async fn trigger_account_after_relink(
        &self,
        account_id: i64,
    ) -> Result<TriggerOutcome, TriggerError> {
        if self.inner.shutdown.is_cancelled() {
            return Ok(TriggerOutcome::ShuttingDown);
        }
        if self.inner.db.get_account(account_id).await?.is_none() {
            self.inner.remove_idle_account_lock(account_id);
            return Err(TriggerError::NotFound);
        }
        self.inner.trigger_account_or_queue(account_id)
    }

    /// Trigger a background sync for every linked account whose status is not
    /// `needs_relink`. Up to `MAX_CONCURRENT_SYNCS` run concurrently; any
    /// additional eligible accounts hold their per-account lock and wait
    /// cancellably for a semaphore permit so none are starved.
    pub async fn trigger_all_eligible(&self) -> Result<TriggerAllSummary, TriggerError> {
        if self.inner.shutdown.is_cancelled() {
            return Ok(TriggerAllSummary {
                started: 0,
                already_running: 0,
                skipped_needs_relink: 0,
                skipped_not_due: 0,
                busy: 0,
                shutting_down: true,
            });
        }
        let accounts = self.inner.db.list_accounts().await?;
        self.inner.dispatch_accounts(&accounts, Dispatch::All)
    }

    /// Transition every eligible idle account to `needs_resync` (while holding
    /// its per-account lock) and start a full resync for each.
    pub async fn trigger_all_eligible_resync(&self) -> Result<TriggerAllSummary, TriggerError> {
        let mut summary = TriggerAllSummary::default();
        if self.inner.shutdown.is_cancelled() {
            summary.shutting_down = true;
            return Ok(summary);
        }
        let accounts = self.inner.db.list_accounts().await?;
        for account in &accounts {
            if account.status == crate::db::accounts::AccountStatus::NeedsRelink {
                summary.skipped_needs_relink += 1;
                continue;
            }
            match self
                .inner
                .acquire_account_sync_guard(account.id, PermitAcquisition::Wait)?
            {
                Ok(acquired) => {
                    self.inner.db.request_resync(account.id).await?;
                    match self.inner.spawn_locked_account_sync(account.id, acquired) {
                        TriggerOutcome::Started => summary.started += 1,
                        TriggerOutcome::AlreadyRunning | TriggerOutcome::Queued => {
                            summary.already_running += 1;
                        }
                        TriggerOutcome::Busy => summary.busy += 1,
                        TriggerOutcome::ShuttingDown => {
                            summary.shutting_down = true;
                            break;
                        }
                    }
                }
                Err(TriggerOutcome::AlreadyRunning | TriggerOutcome::Queued) => {
                    summary.already_running += 1;
                }
                Err(TriggerOutcome::Busy) => summary.busy += 1,
                Err(TriggerOutcome::ShuttingDown) => {
                    summary.shutting_down = true;
                    break;
                }
                Err(TriggerOutcome::Started) => summary.started += 1,
            }
        }
        Ok(summary)
    }

    /// True if `account_id` currently has an active sync holding its per-account lock.
    pub fn is_account_syncing(&self, account_id: i64) -> bool {
        self.inner.account_sync_in_flight(account_id)
    }

    /// Drop idle per-account lock and pending-rerun state for an unlinked
    /// account. If a sync is currently in flight, clears any queued rerun so
    /// the task will exit cleanly without rescheduling.
    pub fn forget_account(&self, account_id: i64) {
        self.inner.remove_idle_account_lock(account_id);
    }

    /// Total panics observed across worker tasks since creation.
    pub fn panicked_task_count(&self) -> usize {
        self.inner.panicked_tasks.load(Ordering::SeqCst)
    }

    /// Signal cancellation so scheduler/janitor sleeps exit immediately,
    /// active syncs stop at their next page boundary, and new triggers are rejected.
    pub fn begin_shutdown(&self) {
        self.inner.shutdown.cancel();
    }

    /// Cancel and drain all tracked worker tasks until `deadline`. Any task
    /// still running when `deadline` passes is aborted and counted.
    pub async fn shutdown_until(&self, deadline: tokio::time::Instant) -> SyncDrainReport {
        self.begin_shutdown();
        let mut set = {
            let Ok(mut guard) = self.inner.tasks.lock() else {
                tracing::error!("sync worker JoinSet mutex poisoned during shutdown drain");
                return SyncDrainReport {
                    timed_out: true,
                    ..SyncDrainReport::default()
                };
            };
            std::mem::take(&mut *guard)
        };

        let mut report = SyncDrainReport::default();
        loop {
            match tokio::time::timeout_at(deadline, set.join_next()).await {
                Ok(Some(res)) => self.inner.observe_join_result(res, Some(&mut report)),
                Ok(None) => break,
                Err(_) => {
                    report.timed_out = true;
                    let aborted_accounts = self.inner.in_flight_account_ids();
                    tracing::warn!(
                        remaining_tasks = set.len(),
                        "sync worker shutdown drain deadline expired; aborting remaining tasks"
                    );
                    set.abort_all();
                    while let Some(res) = set.join_next().await {
                        self.inner.observe_join_result(res, Some(&mut report));
                    }
                    for account_id in aborted_accounts {
                        if let Err(err) = self
                            .inner
                            .db
                            .reset_account_status_if_syncing(account_id)
                            .await
                        {
                            tracing::warn!(
                                account_id,
                                error = %err,
                                "failed to reset stale syncing status after task abort"
                            );
                        }
                    }
                    break;
                }
            }
        }
        report
    }
}
