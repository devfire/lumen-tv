//! Periodic and on-demand background sync worker (+ periodic cache janitor).
//!
//! Design (PLAN.md §Architecture & §Implementation order Step 6):
//! - Per-account async lock (`tokio::sync::Mutex`) prevents overlapping syncs
//!   for the same account whether triggered periodically or via the admin UI.
//! - Concurrency across accounts is bounded by a semaphore whose permit is
//!   acquired *before* spawning (`rust-advanced-patterns` #5).
//! - Periodic ticks sleep with cancellable jitter (`tokio::select!` against
//!   the shared [`CancellationToken`]) so shutdown is never delayed by a sleep.
//! - All background tasks (scheduler, per-account sync runs, optional cache
//!   janitor) live in a tracked [`JoinSet`] so panics are surfaced via
//!   [`JoinError`] and shutdown drains cleanly under a shared deadline before
//!   aborting as a last resort (`rust-resilient-services` #8).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinError, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::cache::PassThroughCache;
use crate::crypto::MasterKey;
use crate::db::Db;
use crate::db::accounts::AccountStatus;
use crate::error::{AppError, AppResult};
use crate::providers::google::api::GoogleApi;
use crate::providers::google::auth::{AccountAuth, GoogleAuth};
use crate::providers::google::sync::{
    GoogleLibrary, SyncReport, sync_account_lifecycle, sync_account_with_cancel,
};

/// Maximum simultaneous account sync tasks (permit acquired before spawn).
const MAX_CONCURRENT_SYNCS: usize = 4;
/// Upper bound on periodic sync jitter (PLAN.md: interval + jitter).
const MAX_JITTER: Duration = Duration::from_secs(300);
/// Default periodic cache janitor interval (PLAN.md §Image cache: every 10 min).
pub const DEFAULT_CACHE_GC_INTERVAL: Duration = Duration::from_secs(600);

/// Consumer-owned port for executing one account's sync (`rust-advanced-patterns` #15).
#[async_trait]
pub trait AccountSyncer: Send + Sync {
    async fn sync_account(
        &self,
        account_id: i64,
        cancel: CancellationToken,
    ) -> AppResult<SyncReport>;
}

/// Production [`AccountSyncer`] wired to Google Photos library sync.
pub struct GoogleAccountSyncer {
    db: Db,
    master_key: Arc<MasterKey>,
    auth: GoogleAuth,
    api: GoogleApi,
}

impl GoogleAccountSyncer {
    pub fn new(db: Db, master_key: Arc<MasterKey>, auth: GoogleAuth, api: GoogleApi) -> Self {
        Self {
            db,
            master_key,
            auth,
            api,
        }
    }
}

#[async_trait]
impl AccountSyncer for GoogleAccountSyncer {
    async fn sync_account(
        &self,
        account_id: i64,
        cancel: CancellationToken,
    ) -> AppResult<SyncReport> {
        sync_account_lifecycle(&self.db, account_id, &self.master_key, |creds| {
            let auth = self.auth.clone();
            let api = self.api.clone();
            let db = self.db.clone();
            async move {
                let account_auth =
                    AccountAuth::new(auth, creds.email, creds.master_token, creds.android_id);
                let source = GoogleLibrary::new(&api, &account_auth);
                sync_account_with_cancel(&db, &source, account_id, &cancel).await
            }
        })
        .await
    }
}

/// Strategy for adding jitter to periodic sync intervals. Injected so tests
/// using paused Tokio time remain 100% deterministic.
pub trait JitterSource: Send + Sync {
    fn jitter(&self, max: Duration) -> Duration;
}

/// Production CSPRNG-backed uniform jitter in `[0, max]`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RandomJitter;

impl JitterSource for RandomJitter {
    fn jitter(&self, max: Duration) -> Duration {
        let max_ms = u64::try_from(max.as_millis()).unwrap_or(u64::MAX);
        if max_ms == 0 {
            return Duration::ZERO;
        }
        let mut raw = [0u8; 8];
        if getrandom::fill(&mut raw).is_err() {
            return Duration::ZERO;
        }
        let sample = u64::from_le_bytes(raw) % max_ms.saturating_add(1);
        Duration::from_millis(sample)
    }
}

/// Deterministic jitter for tests.
#[derive(Debug, Clone, Copy)]
pub struct FixedJitter(pub Duration);

impl JitterSource for FixedJitter {
    fn jitter(&self, max: Duration) -> Duration {
        self.0.min(max)
    }
}

/// Result of requesting an on-demand sync for a single account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerOutcome {
    Started,
    AlreadyRunning,
    Busy,
    ShuttingDown,
}

/// Aggregate result of requesting an on-demand sync across all linked accounts.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TriggerAllSummary {
    pub started: usize,
    pub already_running: usize,
    pub skipped_needs_relink: usize,
    pub busy: usize,
    pub shutting_down: bool,
}

/// Summary of tracked background worker tasks observed during graceful shutdown.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SyncDrainReport {
    pub completed: usize,
    pub panicked: usize,
    pub aborted: usize,
    pub timed_out: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerTaskKind {
    Scheduler,
    CacheJanitor,
    AccountSync { account_id: i64 },
}

struct Inner {
    db: Db,
    syncer: Arc<dyn AccountSyncer>,
    interval: Duration,
    jitter: Arc<dyn JitterSource>,
    shutdown: CancellationToken,
    /// Per-account locks; outer std::sync::Mutex is only held to look up or
    /// insert the `Arc<tokio::sync::Mutex<()>>` and is never held across `.await`.
    account_locks: Mutex<HashMap<i64, Arc<tokio::sync::Mutex<()>>>>,
    concurrency_sem: Arc<Semaphore>,
    /// Tracked background tasks; std::sync::Mutex is never held across `.await`.
    tasks: Mutex<JoinSet<WorkerTaskKind>>,
    scheduler_started: AtomicBool,
    janitor_started: AtomicBool,
    panicked_tasks: AtomicUsize,
}

impl Inner {
    fn lock_for_account(&self, account_id: i64) -> AppResult<Arc<tokio::sync::Mutex<()>>> {
        let mut map = self
            .account_locks
            .lock()
            .map_err(|_| AppError::Internal("sync worker lock map poisoned".to_string()))?;
        Ok(Arc::clone(
            map.entry(account_id)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        ))
    }

    fn observe_join_result(
        &self,
        res: Result<WorkerTaskKind, JoinError>,
        report: Option<&mut SyncDrainReport>,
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
                    "background sync worker task panicked"
                );
                if let Some(r) = report {
                    r.panicked += 1;
                }
            }
            Err(err) => {
                if err.is_cancelled() {
                    if let Some(r) = report {
                        r.aborted += 1;
                    }
                } else {
                    tracing::warn!(
                        task_id = %err.id(),
                        error = %err,
                        "background sync worker task terminated abnormally"
                    );
                }
            }
        }
    }

    fn reap_finished_locked(&self, set: &mut JoinSet<WorkerTaskKind>) {
        while let Some(res) = set.try_join_next() {
            self.observe_join_result(res, None);
        }
    }

    fn spawn_tracked<F>(&self, fut: F) -> bool
    where
        F: std::future::Future<Output = WorkerTaskKind> + Send + 'static,
    {
        if self.shutdown.is_cancelled() {
            return false;
        }
        let Ok(mut set) = self.tasks.lock() else {
            tracing::error!("sync worker JoinSet mutex poisoned; refusing to spawn task");
            return false;
        };
        if self.shutdown.is_cancelled() {
            return false;
        }
        self.reap_finished_locked(&mut set);
        set.spawn(fut);
        true
    }

    fn next_sleep_duration(&self) -> Duration {
        let max_jitter = (self.interval / 4).min(MAX_JITTER);
        self.interval.saturating_add(self.jitter.jitter(max_jitter))
    }

    fn try_spawn_account_sync(self: &Arc<Self>, account_id: i64) -> AppResult<TriggerOutcome> {
        if self.shutdown.is_cancelled() {
            return Ok(TriggerOutcome::ShuttingDown);
        }
        let acct_lock = self.lock_for_account(account_id)?;
        let Ok(acct_guard) = acct_lock.try_lock_owned() else {
            return Ok(TriggerOutcome::AlreadyRunning);
        };
        let Ok(permit) = Arc::clone(&self.concurrency_sem).try_acquire_owned() else {
            drop(acct_guard);
            return Ok(TriggerOutcome::Busy);
        };

        let inner = Arc::clone(self);
        let cancel = self.shutdown.child_token();
        let spawned = self.spawn_tracked(async move {
            run_account_sync_task(inner, account_id, acct_guard, permit, cancel).await
        });
        if spawned {
            Ok(TriggerOutcome::Started)
        } else {
            Ok(TriggerOutcome::ShuttingDown)
        }
    }
}

async fn run_account_sync_task(
    inner: Arc<Inner>,
    account_id: i64,
    _acct_guard: OwnedMutexGuard<()>,
    _permit: OwnedSemaphorePermit,
    cancel: CancellationToken,
) -> WorkerTaskKind {
    tracing::info!(account_id, "starting background library sync");
    match inner.syncer.sync_account(account_id, cancel).await {
        Ok(report) => {
            tracing::info!(
                account_id,
                pages = report.pages,
                items = report.items,
                deletions = report.deletions,
                state = %report.state,
                "background library sync finished"
            );
        }
        Err(err) => {
            tracing::warn!(
                account_id,
                error_code = err.code(),
                error = %err,
                "background library sync failed"
            );
        }
    }
    WorkerTaskKind::AccountSync { account_id }
}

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
        Self {
            inner: Arc::new(Inner {
                db,
                syncer,
                interval: interval.max(Duration::from_secs(1)),
                jitter,
                shutdown: CancellationToken::new(),
                account_locks: Mutex::new(HashMap::new()),
                concurrency_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_SYNCS)),
                tasks: Mutex::new(JoinSet::new()),
                scheduler_started: AtomicBool::new(false),
                janitor_started: AtomicBool::new(false),
                panicked_tasks: AtomicUsize::new(0),
            }),
        }
    }

    /// Start the periodic jittered sync scheduler (idempotent; at most one
    /// scheduler runs per worker).
    pub fn start_periodic(&self) {
        if self
            .inner
            .scheduler_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let inner = Arc::clone(&self.inner);
        let worker = self.clone();
        if !self.inner.spawn_tracked(async move {
            loop {
                let delay = inner.next_sleep_duration();
                tokio::select! {
                    () = inner.shutdown.cancelled() => {
                        tracing::debug!("periodic sync scheduler exiting on shutdown");
                        break;
                    }
                    () = tokio::time::sleep(delay) => {}
                }
                if inner.shutdown.is_cancelled() {
                    break;
                }
                match worker.trigger_all_eligible().await {
                    Ok(summary) => {
                        tracing::debug!(
                            started = summary.started,
                            already_running = summary.already_running,
                            skipped_needs_relink = summary.skipped_needs_relink,
                            busy = summary.busy,
                            "periodic sync tick dispatched"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "periodic sync tick failed to list accounts");
                    }
                }
            }
            WorkerTaskKind::Scheduler
        }) {
            self.inner.scheduler_started.store(false, Ordering::SeqCst);
        }
    }

    /// Start the periodic disk-cache janitor (PLAN.md §Image cache: every 10m).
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
        let inner = Arc::clone(&self.inner);
        if !self.inner.spawn_tracked(async move {
            loop {
                tokio::select! {
                    () = inner.shutdown.cancelled() => {
                        tracing::debug!("periodic cache janitor exiting on shutdown");
                        break;
                    }
                    () = tokio::time::sleep(interval) => {}
                }
                if inner.shutdown.is_cancelled() {
                    break;
                }
                match cache.gc().await {
                    Ok(report) => {
                        tracing::debug!(
                            expired = report.expired_removed,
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
    /// Returns [`AppError::NotFound`] if the account does not exist.
    pub async fn trigger_account(&self, account_id: i64) -> AppResult<TriggerOutcome> {
        if self.inner.shutdown.is_cancelled() {
            return Ok(TriggerOutcome::ShuttingDown);
        }
        if self.inner.db.get_account(account_id).await?.is_none() {
            return Err(AppError::NotFound);
        }
        self.inner.try_spawn_account_sync(account_id)
    }

    /// Trigger an immediate background sync for every linked account whose
    /// status is not `needs_relink`.
    pub async fn trigger_all_eligible(&self) -> AppResult<TriggerAllSummary> {
        let mut summary = TriggerAllSummary::default();
        if self.inner.shutdown.is_cancelled() {
            summary.shutting_down = true;
            return Ok(summary);
        }
        let accounts = self.inner.db.list_accounts().await?;
        for account in accounts {
            if account.status == AccountStatus::NeedsRelink {
                summary.skipped_needs_relink += 1;
                continue;
            }
            match self.inner.try_spawn_account_sync(account.id)? {
                TriggerOutcome::Started => summary.started += 1,
                TriggerOutcome::AlreadyRunning => summary.already_running += 1,
                TriggerOutcome::Busy => summary.busy += 1,
                TriggerOutcome::ShuttingDown => {
                    summary.shutting_down = true;
                    break;
                }
            }
        }
        Ok(summary)
    }

    /// True if `account_id` currently has an active sync holding its per-account lock.
    pub fn is_account_syncing(&self, account_id: i64) -> bool {
        let Ok(map) = self.inner.account_locks.lock() else {
            return false;
        };
        let Some(lock) = map.get(&account_id) else {
            return false;
        };
        lock.try_lock().is_err()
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
                    tracing::warn!(
                        remaining_tasks = set.len(),
                        "sync worker shutdown drain deadline expired; aborting remaining tasks"
                    );
                    set.abort_all();
                    while let Some(res) = set.join_next().await {
                        self.inner.observe_join_result(res, Some(&mut report));
                    }
                    break;
                }
            }
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use tokio::sync::Notify;

    use super::*;
    use crate::crypto::SecretText;

    async fn seed_db(account_count: usize) -> (Db, Vec<i64>) {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let key = MasterKey::generate().expect("key");
        let mut ids = Vec::new();
        for i in 0..account_count {
            let acct = db
                .upsert_google_account(
                    &key,
                    &format!("user{i}@example.com"),
                    &SecretText::new(format!("master-{i}")),
                    &format!("android-{i}"),
                )
                .await
                .expect("account");
            ids.push(acct.id);
        }
        (db, ids)
    }

    struct GatedSyncer {
        started: Notify,
        release: Notify,
        calls: AtomicUsize,
        max_concurrent: AtomicUsize,
        active: AtomicUsize,
    }

    impl GatedSyncer {
        fn new() -> Self {
            Self {
                started: Notify::new(),
                release: Notify::new(),
                calls: AtomicUsize::new(0),
                max_concurrent: AtomicUsize::new(0),
                active: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl AccountSyncer for GatedSyncer {
        async fn sync_account(
            &self,
            _account_id: i64,
            cancel: CancellationToken,
        ) -> AppResult<SyncReport> {
            let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_concurrent.fetch_max(cur, Ordering::SeqCst);
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.started.notify_waiters();
            tokio::select! {
                () = self.release.notified() => {}
                () = cancel.cancelled() => {}
            }
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(SyncReport {
                pages: 1,
                items: 2,
                deletions: 0,
                state: "ready".to_string(),
            })
        }
    }

    struct CountingSyncer {
        calls: Mutex<Vec<i64>>,
        notify: Notify,
    }

    impl CountingSyncer {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                notify: Notify::new(),
            }
        }

        fn calls(&self) -> Vec<i64> {
            self.calls.lock().expect("lock").clone()
        }
    }

    #[async_trait]
    impl AccountSyncer for CountingSyncer {
        async fn sync_account(
            &self,
            account_id: i64,
            _cancel: CancellationToken,
        ) -> AppResult<SyncReport> {
            self.calls.lock().expect("lock").push(account_id);
            self.notify.notify_waiters();
            Ok(SyncReport::default())
        }
    }

    struct HangingSyncer {
        started: Notify,
    }

    impl HangingSyncer {
        fn new() -> Self {
            Self {
                started: Notify::new(),
            }
        }
    }

    #[async_trait]
    impl AccountSyncer for HangingSyncer {
        async fn sync_account(
            &self,
            _account_id: i64,
            _cancel: CancellationToken,
        ) -> AppResult<SyncReport> {
            self.started.notify_waiters();
            std::future::pending::<()>().await;
            Ok(SyncReport::default())
        }
    }

    struct PanickingSyncer;

    #[async_trait]
    impl AccountSyncer for PanickingSyncer {
        #[allow(clippy::panic)]
        async fn sync_account(
            &self,
            _account_id: i64,
            _cancel: CancellationToken,
        ) -> AppResult<SyncReport> {
            panic!("intentional syncer panic for JoinError test");
        }
    }

    #[tokio::test]
    async fn per_account_lock_prevents_overlapping_syncs_and_allows_rerun_after_completion() {
        let (db, ids) = seed_db(1).await;
        let acct = ids[0];
        let syncer = Arc::new(GatedSyncer::new());
        let worker = SyncWorker::with_jitter(
            db,
            syncer.clone(),
            Duration::from_secs(60),
            Arc::new(FixedJitter(Duration::ZERO)),
        );

        let started_fut = syncer.started.notified();
        assert_eq!(
            worker.trigger_account(acct).await.expect("first trigger"),
            TriggerOutcome::Started
        );
        started_fut.await;
        assert!(worker.is_account_syncing(acct));

        // Second trigger while first is in flight is rejected as AlreadyRunning.
        assert_eq!(
            worker.trigger_account(acct).await.expect("second trigger"),
            TriggerOutcome::AlreadyRunning
        );
        assert_eq!(syncer.max_concurrent.load(Ordering::SeqCst), 1);

        // Release first sync and drain via a brief yield until lock is free.
        syncer.release.notify_waiters();
        for _ in 0..50 {
            if !worker.is_account_syncing(acct) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(!worker.is_account_syncing(acct));

        // Now a follow-up trigger starts cleanly and drains on shutdown.
        let started2 = syncer.started.notified();
        assert_eq!(
            worker.trigger_account(acct).await.expect("third trigger"),
            TriggerOutcome::Started
        );
        started2.await;

        let report = worker
            .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
            .await;
        assert!(!report.timed_out);
        assert_eq!(report.panicked, 0);
        assert_eq!(syncer.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn periodic_scheduler_honours_interval_plus_jitter_and_skips_needs_relink() {
        let (db, ids) = seed_db(2).await;
        db.set_account_status(ids[1], AccountStatus::NeedsRelink)
            .await
            .expect("mark relink");

        // Pause Tokio time after SQLite pool initialization so sqlx's
        // background worker thread does not race auto-advancing acquire timers.
        tokio::time::pause();

        let syncer = Arc::new(CountingSyncer::new());
        let worker = SyncWorker::with_jitter(
            db,
            syncer.clone(),
            Duration::from_secs(60),
            Arc::new(FixedJitter(Duration::from_secs(10))),
        );
        worker.start_periodic();
        // Calling start_periodic twice must be idempotent.
        worker.start_periodic();

        // Advance 65s (< 60s + 10s jitter): no tick yet.
        tokio::time::advance(Duration::from_secs(65)).await;
        tokio::task::yield_now().await;
        assert!(syncer.calls().is_empty());

        // Advance past 70s: tick fires for ids[0] only (ids[1] is needs_relink).
        let notified = syncer.notify.notified();
        tokio::time::advance(Duration::from_secs(6)).await;
        notified.await;

        let report = worker
            .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
            .await;
        assert!(!report.timed_out);
        assert_eq!(syncer.calls(), vec![ids[0]]);
    }

    #[tokio::test]
    async fn shutdown_aborts_stuck_sync_after_deadline_and_rejects_new_triggers() {
        let (db, ids) = seed_db(1).await;
        let syncer = Arc::new(HangingSyncer::new());
        let worker = SyncWorker::with_jitter(
            db,
            syncer.clone(),
            Duration::from_secs(60),
            Arc::new(FixedJitter(Duration::ZERO)),
        );

        let started = syncer.started.notified();
        assert_eq!(
            worker.trigger_account(ids[0]).await.expect("trigger"),
            TriggerOutcome::Started
        );
        started.await;

        tokio::time::pause();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        let report = worker.shutdown_until(deadline).await;
        assert!(report.timed_out);
        assert_eq!(report.aborted, 1);

        // Post-shutdown triggers fail closed with ShuttingDown.
        assert_eq!(
            worker
                .trigger_account(ids[0])
                .await
                .expect("trigger after shutdown"),
            TriggerOutcome::ShuttingDown
        );
    }

    #[tokio::test]
    async fn panicking_sync_task_is_observed_via_join_error_and_counted() {
        let (db, ids) = seed_db(1).await;
        let worker = SyncWorker::with_jitter(
            db,
            Arc::new(PanickingSyncer),
            Duration::from_secs(60),
            Arc::new(FixedJitter(Duration::ZERO)),
        );

        assert_eq!(
            worker.trigger_account(ids[0]).await.expect("trigger"),
            TriggerOutcome::Started
        );

        let report = worker
            .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
            .await;
        assert!(!report.timed_out);
        assert_eq!(report.panicked, 1);
        assert_eq!(worker.panicked_task_count(), 1);
    }
}
