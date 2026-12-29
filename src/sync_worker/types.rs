//! Shared value types and task bookkeeping for the sync worker.

use std::time::Duration;

use thiserror::Error;

use crate::db::{CommitError, DbError};

/// Why an on-demand sync could not be requested.
#[derive(Debug, Error)]
pub enum TriggerError {
    #[error("not found")]
    NotFound,

    #[error(transparent)]
    Db(#[from] DbError),

    /// The full-resync request lost a race with another sync.
    #[error(transparent)]
    Resync(#[from] CommitError),

    #[error("internal error: {0}")]
    Internal(String),
}

/// Default periodic cache janitor interval (every 10 min).
pub const DEFAULT_CACHE_GC_INTERVAL: Duration = Duration::from_secs(600);

/// Result of requesting an on-demand sync for a single account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerOutcome {
    Started,
    /// A sync is already running for this account and a follow-up rerun has
    /// been queued behind it (used after relink so fresh credentials sync
    /// immediately once the stale in-flight run exits).
    Queued,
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
    /// Eligible accounts skipped only by the periodic due check (their
    /// per-account resync interval has not elapsed yet).
    pub skipped_not_due: usize,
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
pub(super) enum WorkerTaskKind {
    Scheduler,
    CacheJanitor,
    AccountSync { account_id: i64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PermitAcquisition {
    /// Fail fast with [`TriggerOutcome::Busy`] when all permits are in use.
    Immediate,
    /// Acquire immediately if a permit is free; otherwise keep the per-account
    /// lock and wait cancellably inside the task so batch/periodic syncs never
    /// starve accounts beyond `MAX_CONCURRENT_SYNCS`.
    Wait,
}
