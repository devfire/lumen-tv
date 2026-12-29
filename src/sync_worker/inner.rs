//! Worker shared state: per-account locks, concurrency bound, task tracking,
//! dispatch, and the per-account sync task body.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Notify, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinError, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::cache::Clock;
use crate::db::Db;
use crate::db::accounts::{
    Account, AccountStatus, RESYNC_MANUAL_ONLY_SECS, effective_resync_interval_secs,
};
use crate::error::{AppError, AppResult};

use super::MAX_JITTER;
use super::syncer::{AccountSyncer, JitterSource};
use super::types::{
    PermitAcquisition, SyncDrainReport, TriggerAllSummary, TriggerOutcome, WorkerTaskKind,
};

pub(super) struct Inner {
    pub(super) db: Db,
    pub(super) syncer: Arc<dyn AccountSyncer>,
    pub(super) interval: Duration,
    pub(super) jitter: Arc<dyn JitterSource>,
    pub(super) shutdown: CancellationToken,
    /// Per-account locks; outer std::sync::Mutex is only held to look up or
    /// insert the `Arc<tokio::sync::Mutex<()>>` and is never held across `.await`.
    pub(super) account_locks: Mutex<HashMap<i64, Arc<tokio::sync::Mutex<()>>>>,
    /// Accounts that need one follow-up sync immediately after their current
    /// in-flight sync exits (e.g. relinked while an older sync was running).
    pub(super) pending_reruns: Arc<Mutex<HashSet<i64>>>,
    pub(super) concurrency_sem: Arc<Semaphore>,
    /// Tracked background tasks; std::sync::Mutex is never held across `.await`.
    pub(super) tasks: Mutex<JoinSet<WorkerTaskKind>>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) schedule_changed: Arc<Notify>,
    pub(super) scheduler_started: AtomicBool,
    pub(super) janitor_started: AtomicBool,
    pub(super) panicked_tasks: AtomicUsize,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

pub(super) struct AcquiredAccountSync {
    pub(super) acct_lock: Arc<tokio::sync::Mutex<()>>,
    pub(super) acct_guard: OwnedMutexGuard<()>,
    pub(super) initial_permit: Option<OwnedSemaphorePermit>,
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

    /// Remove idle lock entries for accounts no longer present in `existing_ids`.
    /// Entries with another live `Arc` handle (or currently locked) are retained
    /// until their active task finishes so lock identity is never split.
    fn prune_account_locks(&self, existing_ids: &HashSet<i64>) {
        if let Ok(mut pending) = self.pending_reruns.lock() {
            pending.retain(|id| existing_ids.contains(id));
        }
        let Ok(mut map) = self.account_locks.lock() else {
            return;
        };
        map.retain(|id, lock| {
            existing_ids.contains(id) || Arc::strong_count(lock) > 1 || lock.try_lock().is_err()
        });
    }

    pub(super) fn remove_idle_account_lock(&self, account_id: i64) {
        if let Ok(mut pending) = self.pending_reruns.lock() {
            pending.remove(&account_id);
        }
        let Ok(mut map) = self.account_locks.lock() else {
            return;
        };
        if map
            .get(&account_id)
            .is_some_and(|lock| Arc::strong_count(lock) == 1 && lock.try_lock().is_ok())
        {
            map.remove(&account_id);
        }
    }

    pub(super) fn in_flight_account_ids(&self) -> Vec<i64> {
        let Ok(map) = self.account_locks.lock() else {
            return Vec::new();
        };
        map.iter()
            .filter_map(|(&id, lock)| lock.try_lock().is_err().then_some(id))
            .collect()
    }

    pub(super) fn observe_join_result(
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

    pub(super) fn spawn_tracked<F>(&self, fut: F) -> bool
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

    fn effective_interval_secs(&self, account: &Account) -> i64 {
        let default_secs = i64::try_from(self.interval.as_secs()).unwrap_or(i64::MAX);
        effective_resync_interval_secs(account.resync_interval_secs, default_secs)
    }

    /// Next due time (ms) for `account`, or `None` when it is never
    /// periodically due (needs-relink or manual-only).
    fn account_due_ms(&self, account: &Account) -> Option<i64> {
        if account.status == AccountStatus::NeedsRelink {
            return None;
        }
        let effective = self.effective_interval_secs(account);
        if effective == RESYNC_MANUAL_ONLY_SECS {
            return None;
        }
        let base_ms = account.last_sync_at.unwrap_or(account.created_at);
        Some(base_ms.saturating_add(effective.saturating_mul(1000)))
    }

    pub(super) fn account_sync_in_flight(&self, account_id: i64) -> bool {
        let Ok(map) = self.account_locks.lock() else {
            return false;
        };
        let Some(lock) = map.get(&account_id) else {
            return false;
        };
        lock.try_lock().is_err()
    }

    /// Sleep until the earliest account is due (anchored to its last
    /// completed sync, so sync duration does not skip a tick), plus jitter
    /// bounded by that account's interval. Accounts already syncing are
    /// excluded: their next due is computed from their fresh
    /// `last_sync_at` once they finish and are reloaded. With no due-able
    /// account, poll after the server-default interval (a settings change
    /// wakes the scheduler earlier via `schedule_changed`).
    pub(super) fn next_sleep_duration(&self, accounts: &[Account], now_ms: i64) -> Duration {
        let mut earliest: Option<(i64, i64)> = None;
        for account in accounts {
            if account.status == AccountStatus::Syncing
                || self.account_sync_in_flight(account.id)
            {
                continue;
            }
            if let Some(due_ms) = self.account_due_ms(account) {
                let effective = self.effective_interval_secs(account);
                if earliest.is_none_or(|(d, _)| due_ms < d) {
                    earliest = Some((due_ms, effective));
                }
            }
        }
        let Some((due_ms, effective)) = earliest else {
            return self.interval;
        };
        let wait = Duration::from_millis(u64::try_from(due_ms.saturating_sub(now_ms).max(0)).unwrap_or(0));
        let max_jitter = (Duration::from_secs(u64::try_from(effective.max(1)).unwrap_or(1)) / 4).min(MAX_JITTER);
        wait.saturating_add(self.jitter.jitter(max_jitter))
    }

    pub(super) fn acquire_account_sync_guard(
        &self,
        account_id: i64,
        mode: PermitAcquisition,
    ) -> AppResult<Result<AcquiredAccountSync, TriggerOutcome>> {
        if self.shutdown.is_cancelled() {
            return Ok(Err(TriggerOutcome::ShuttingDown));
        }
        let acct_lock = self.lock_for_account(account_id)?;
        let Ok(acct_guard) = Arc::clone(&acct_lock).try_lock_owned() else {
            return Ok(Err(TriggerOutcome::AlreadyRunning));
        };
        let initial_permit = match Arc::clone(&self.concurrency_sem).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => match mode {
                PermitAcquisition::Immediate => {
                    drop(acct_guard);
                    return Ok(Err(TriggerOutcome::Busy));
                }
                PermitAcquisition::Wait => None,
            },
        };
        Ok(Ok(AcquiredAccountSync {
            acct_lock,
            acct_guard,
            initial_permit,
        }))
    }

    pub(super) fn spawn_locked_account_sync(
        &self,
        account_id: i64,
        acquired: AcquiredAccountSync,
    ) -> TriggerOutcome {
        let syncer = Arc::clone(&self.syncer);
        let concurrency_sem = Arc::clone(&self.concurrency_sem);
        let pending_reruns = Arc::clone(&self.pending_reruns);
        let cancel = self.shutdown.child_token();
        let spawned = self.spawn_tracked(async move {
            run_account_sync_task(
                syncer,
                concurrency_sem,
                account_id,
                acquired.acct_lock,
                acquired.acct_guard,
                acquired.initial_permit,
                pending_reruns,
                cancel,
            )
            .await
        });
        if spawned {
            TriggerOutcome::Started
        } else {
            TriggerOutcome::ShuttingDown
        }
    }

    pub(super) fn spawn_account_sync(
        &self,
        account_id: i64,
        mode: PermitAcquisition,
    ) -> AppResult<TriggerOutcome> {
        match self.acquire_account_sync_guard(account_id, mode)? {
            Ok(acquired) => Ok(self.spawn_locked_account_sync(account_id, acquired)),
            Err(outcome) => Ok(outcome),
        }
    }

    /// Start a sync for `account_id` immediately, or queue one follow-up run
    /// if a sync is already in flight (used after relinking so fresh
    /// credentials do not wait for the next periodic tick).
    pub(super) fn trigger_account_or_queue(&self, account_id: i64) -> AppResult<TriggerOutcome> {
        if self.shutdown.is_cancelled() {
            return Ok(TriggerOutcome::ShuttingDown);
        }
        // Record the rerun request BEFORE attempting the per-account lock.
        // If `try_lock_owned` fails, the active task is guaranteed to still
        // hold the guard and will observe this flag after dropping it.
        {
            let mut pending = self
                .pending_reruns
                .lock()
                .map_err(|_| AppError::Internal("sync worker rerun map poisoned".to_string()))?;
            pending.insert(account_id);
        }
        match self.spawn_account_sync(account_id, PermitAcquisition::Wait)? {
            TriggerOutcome::Started => Ok(TriggerOutcome::Started),
            TriggerOutcome::AlreadyRunning => Ok(TriggerOutcome::Queued),
            TriggerOutcome::ShuttingDown => {
                if let Ok(mut pending) = self.pending_reruns.lock() {
                    pending.remove(&account_id);
                }
                Ok(TriggerOutcome::ShuttingDown)
            }
            TriggerOutcome::Busy | TriggerOutcome::Queued => Ok(TriggerOutcome::Queued),
        }
    }

    /// Whether `account` is due for a periodic sync at `now_ms`: its
    /// effective interval (per-account setting or the server default) has
    /// elapsed since its last completed sync, or since it was linked when
    /// it has never synced. Manual-only accounts are never due.
    fn account_is_due(&self, account: &Account, now_ms: i64) -> bool {
        self.account_due_ms(account)
            .is_some_and(|due_ms| now_ms >= due_ms)
    }

    pub(super) fn dispatch_eligible_accounts(
        &self,
        accounts: &[Account],
    ) -> AppResult<TriggerAllSummary> {
        self.dispatch_accounts(accounts, false, 0)
    }

    /// Periodic-tick dispatch: only accounts whose per-account resync
    /// interval has elapsed (see `account_is_due`).
    pub(super) fn dispatch_due_accounts(
        &self,
        accounts: &[Account],
        now_ms: i64,
    ) -> AppResult<TriggerAllSummary> {
        self.dispatch_accounts(accounts, true, now_ms)
    }

    fn dispatch_accounts(
        &self,
        accounts: &[Account],
        due_only: bool,
        now_ms: i64,
    ) -> AppResult<TriggerAllSummary> {
        let mut summary = TriggerAllSummary::default();
        if self.shutdown.is_cancelled() {
            summary.shutting_down = true;
            return Ok(summary);
        }
        let existing_ids: HashSet<i64> = accounts.iter().map(|a| a.id).collect();
        self.prune_account_locks(&existing_ids);

        for account in accounts {
            if account.status == AccountStatus::NeedsRelink {
                summary.skipped_needs_relink += 1;
                continue;
            }
            if due_only && !self.account_is_due(account, now_ms) {
                summary.skipped_not_due += 1;
                continue;
            }
            match self.spawn_account_sync(account.id, PermitAcquisition::Wait)? {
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
        Ok(summary)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_account_sync_task(
    syncer: Arc<dyn AccountSyncer>,
    concurrency_sem: Arc<Semaphore>,
    account_id: i64,
    acct_lock: Arc<tokio::sync::Mutex<()>>,
    mut acct_guard: OwnedMutexGuard<()>,
    initial_permit: Option<OwnedSemaphorePermit>,
    pending_reruns: Arc<Mutex<HashSet<i64>>>,
    cancel: CancellationToken,
) -> WorkerTaskKind {
    let _permit = match initial_permit {
        Some(permit) => permit,
        None => {
            tracing::debug!(
                account_id,
                "background library sync waiting for concurrency permit"
            );
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    tracing::debug!(
                        account_id,
                        "queued background library sync cancelled before start"
                    );
                    return WorkerTaskKind::AccountSync { account_id };
                }
                res = concurrency_sem.acquire_owned() => match res {
                    Ok(permit) => permit,
                    Err(_) => return WorkerTaskKind::AccountSync { account_id },
                }
            }
        }
    };
    loop {
        if let Ok(mut pending) = pending_reruns.lock() {
            pending.remove(&account_id);
        }
        tracing::info!(account_id, "starting background library sync");
        match syncer.sync_account(account_id, cancel.clone()).await {
            Ok(report) => {
                tracing::info!(
                    account_id,
                    pages = report.pages,
                    items = report.items,
                    items_skipped = report.items_skipped,
                    collections = report.collections,
                    collections_skipped = report.collections_skipped,
                    deletions = report.deletions,
                    collection_deletions = report.collection_deletions,
                    swept_albums = report.swept_albums,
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
        // Release the per-account guard BEFORE checking `pending_reruns` so
        // `trigger_account_or_queue` (insert -> try_lock_owned) cannot lose a
        // wakeup between check and release.
        drop(acct_guard);
        let rerun = pending_reruns
            .lock()
            .map(|mut pending| pending.remove(&account_id))
            .unwrap_or(false);
        if !rerun || cancel.is_cancelled() {
            break;
        }
        match Arc::clone(&acct_lock).try_lock_owned() {
            Ok(next_guard) => {
                acct_guard = next_guard;
                tracing::info!(
                    account_id,
                    "re-running background library sync after concurrent relink"
                );
            }
            Err(_) => {
                // Another task already acquired the account lock for the rerun.
                break;
            }
        }
    }
    WorkerTaskKind::AccountSync { account_id }
}
