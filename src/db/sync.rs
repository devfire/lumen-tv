//! Sync state persistence: the explicit state machine plus per-page
//! transactional application.
//!
//! Each page's item upserts, deletions and the state advance commit in
//! **one** transaction, so a crash mid-sync resumes exactly at the last
//! committed page — never half a page, never a token advanced past its
//! items.

use crate::error::{AppError, AppResult};

mod cursor;
mod page;

#[cfg(test)]
mod tests;

/// In-progress delta cycle state persisted while paging within a single delta
/// cycle so crashes, transient errors, cancellations, or page-budget stops can
/// resume from `resume_token` instead of restarting from `state(sync_token)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaCycle {
    pub resume_token: String,
    pub pending_sync_token: String,
    pub trigger_next: bool,
}

/// Persisted sync state (mirrors PLAN.md's state machine). During init
/// paging, `pending_sync_token` is the sync token delivered by the first
/// `get_library_state` page, held until init completes. During delta paging,
/// `cycle` holds the active resume token, the target sync token to commit when
/// paging finishes, and whether the server requested another delta cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncState {
    Uninitialized,
    Initializing {
        resume_token: String,
        pending_sync_token: Option<String>,
    },
    Ready {
        sync_token: String,
        cycle: Option<DeltaCycle>,
    },
    NeedsResync,
}

struct PersistedTokens<'a> {
    sync_token: Option<&'a str>,
    resume_token: Option<&'a str>,
    pending_sync_token: Option<&'a str>,
    pending_trigger_next: i64,
}

impl SyncState {
    fn status_str(&self) -> &'static str {
        match self {
            Self::Uninitialized => "uninitialized",
            Self::Initializing { .. } => "initializing",
            Self::Ready { .. } => "ready",
            Self::NeedsResync => "needs_resync",
        }
    }

    fn persisted_tokens(&self) -> PersistedTokens<'_> {
        match self {
            Self::Uninitialized | Self::NeedsResync => PersistedTokens {
                sync_token: None,
                resume_token: None,
                pending_sync_token: None,
                pending_trigger_next: 0,
            },
            Self::Initializing {
                resume_token,
                pending_sync_token,
            } => PersistedTokens {
                sync_token: pending_sync_token.as_deref().filter(|s| !s.is_empty()),
                resume_token: Some(resume_token.as_str()),
                pending_sync_token: None,
                pending_trigger_next: 0,
            },
            Self::Ready {
                sync_token,
                cycle: None,
            } => PersistedTokens {
                sync_token: Some(sync_token.as_str()),
                resume_token: None,
                pending_sync_token: None,
                pending_trigger_next: 0,
            },
            Self::Ready {
                sync_token,
                cycle: Some(cycle),
            } => PersistedTokens {
                sync_token: Some(sync_token.as_str()),
                resume_token: Some(cycle.resume_token.as_str()),
                pending_sync_token: Some(cycle.pending_sync_token.as_str()),
                pending_trigger_next: i64::from(cycle.trigger_next),
            },
        }
    }

    fn validate_for_persist(&self) -> AppResult<()> {
        match self {
            Self::Ready { sync_token, .. } if sync_token.is_empty() => Err(AppError::Internal(
                "cannot persist sync_state 'ready' with empty sync_token".to_string(),
            )),
            Self::Ready {
                cycle: Some(cycle), ..
            } if cycle.resume_token.is_empty() => Err(AppError::Internal(
                "cannot persist sync_state 'ready' delta cycle with empty resume_token".to_string(),
            )),
            Self::Ready {
                cycle: Some(cycle), ..
            } if cycle.pending_sync_token.is_empty() => Err(AppError::Internal(
                "cannot persist sync_state 'ready' delta cycle with empty pending_sync_token"
                    .to_string(),
            )),
            Self::Initializing { resume_token, .. } if resume_token.is_empty() => {
                Err(AppError::Internal(
                    "cannot persist sync_state 'initializing' with empty resume_token".to_string(),
                ))
            }
            Self::Uninitialized
            | Self::Initializing { .. }
            | Self::Ready { .. }
            | Self::NeedsResync => Ok(()),
        }
    }
}

/// Loaded sync state paired with its optimistic-concurrency version and
/// monotonic mark-and-sweep generation. `version == None` means no `sync_state`
/// row existed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncCursor {
    pub state: SyncState,
    pub version: Option<i64>,
    pub sync_generation: i64,
}

/// How [`crate::db::Db::apply_sync_page`] interacts with `sync_generation` and
/// stale-row sweeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncGenerationOp {
    /// Keep the cursor's existing `sync_generation` and do not sweep (delta sync).
    Preserve,
    /// Stamp `sync_state` and upserted items with `generation` without sweeping
    /// (in-progress init page, or init ending in [`SyncState::NeedsResync`]).
    Stamp { generation: i64 },
    /// Stamp `sync_state` and upserted items with `generation`, then delete any
    /// `media_items` for this account with `sync_generation < generation`
    /// (atomic mark-and-sweep on full sync completion).
    StampAndSweep { generation: i64 },
}

impl SyncGenerationOp {
    fn resolve(self, current_generation: i64, next: &SyncState) -> AppResult<(i64, bool)> {
        let (next_generation, sweep) = match self {
            Self::Preserve => (current_generation, false),
            Self::Stamp { generation } => (generation, false),
            Self::StampAndSweep { generation } => {
                if !matches!(next, SyncState::Ready { cycle: None, .. }) {
                    return Err(AppError::Internal(
                        "cannot sweep stale media items unless transitioning to ready without an active delta cycle"
                            .to_string(),
                    ));
                }
                (generation, true)
            }
        };
        if next_generation < 0 {
            return Err(AppError::Internal(format!(
                "cannot persist negative sync_generation {next_generation}"
            )));
        }
        if next_generation < current_generation {
            return Err(AppError::Internal(format!(
                "sync_generation cannot decrease from {current_generation} to {next_generation}"
            )));
        }
        Ok((next_generation, sweep))
    }
}

/// A cached file whose `cache_entries` row was purged during sync because its
/// backing media item was deleted, swept, or transitioned to trashed/archived/
/// locked/non-photo. Callers should unlink `path` on disk best-effort after
/// the transaction commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgedCacheFile {
    pub path: String,
    pub bytes: u64,
}

/// Result of committing one sync page atomically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPageCommit {
    pub cursor: SyncCursor,
    pub swept_items: u64,
    pub swept_albums: u64,
    pub purged_cache_files: Vec<PurgedCacheFile>,
}
