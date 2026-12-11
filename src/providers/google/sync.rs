//! Library sync engine: drives the persisted state machine through the
//! Google library RPCs (init paging, then delta cycles), applying every
//! page transactionally via `Db::apply_sync_page`.
//!
//! Guards (PLAN.md, from gpmc `client.py`): at most 10 delta cycles and
//! 1,000 pages per run; abort if a resume token repeats; abort if a delta
//! cycle claims more data (`trigger_next`) but the sync token did not
//! change.

mod engine;
mod lifecycle;
mod source;

#[cfg(test)]
mod tests;

pub use lifecycle::{AccountCredentials, sync_account_lifecycle};
pub use source::{GoogleLibrary, LibrarySource};

use std::path::PathBuf;

use tokio_util::sync::CancellationToken;

use crate::cache::PassThroughCache;
use crate::db::Db;
use crate::db::sync::{SyncCursor, SyncState};
use crate::error::{AppError, AppResult};

use engine::Ctx;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub pages: usize,
    pub items: usize,
    pub items_skipped: usize,
    pub collections: usize,
    pub collections_skipped: usize,
    pub deletions: usize,
    pub collection_deletions: usize,
    pub swept_albums: usize,
    pub state: String,
}

/// Target for unlinking disk cache files purged during sync page commits.
#[derive(Clone)]
pub enum CachePurgeTarget {
    /// Live server cache: unlinks disk files and updates approximate byte accounting.
    Live(PassThroughCache),
    /// Offline CLI sync: unlinks disk files directly under `cache_dir`.
    Dir(PathBuf),
}

/// Sync one account to completion (or to the first error). On error the
/// failure is recorded in `sync_state.last_error` and the committed state
/// is left exactly at the last applied page, so the next run resumes.
pub async fn sync_account(
    db: &Db,
    source: &dyn LibrarySource,
    account_id: i64,
) -> AppResult<SyncReport> {
    let never = CancellationToken::new();
    sync_account_with_cache_purge(db, source, account_id, &never, None).await
}

/// Sync one account while honouring `cancel` at page boundaries so graceful
/// shutdown stops cleanly after committing the last completed page.
pub async fn sync_account_with_cancel(
    db: &Db,
    source: &dyn LibrarySource,
    account_id: i64,
    cancel: &CancellationToken,
) -> AppResult<SyncReport> {
    sync_account_with_cache_purge(db, source, account_id, cancel, None).await
}

/// Like [`sync_account_with_cancel`], immediately unlinking disk cache files
/// purged by each committed sync page (deletions, sweeps, or items becoming
/// trashed/archived/locked).
pub async fn sync_account_with_cache_purge(
    db: &Db,
    source: &dyn LibrarySource,
    account_id: i64,
    cancel: &CancellationToken,
    cache_purge: Option<CachePurgeTarget>,
) -> AppResult<SyncReport> {
    let mut ctx = Ctx {
        db,
        source,
        account_id,
        cancel,
        cache_purge,
        cursor: None,
        report: SyncReport::default(),
    };
    match ctx.run().await {
        Ok(()) => {
            if ctx.report.items_skipped > 0 || ctx.report.collections_skipped > 0 {
                tracing::warn!(
                    account_id,
                    pages = ctx.report.pages,
                    items = ctx.report.items,
                    items_skipped = ctx.report.items_skipped,
                    collections = ctx.report.collections,
                    collections_skipped = ctx.report.collections_skipped,
                    deletions = ctx.report.deletions,
                    collection_deletions = ctx.report.collection_deletions,
                    swept_albums = ctx.report.swept_albums,
                    "sync completed with skipped items or collections"
                );
            }
            Ok(ctx.report)
        }
        Err(e) => {
            record_sync_failure(db, account_id, ctx.cursor.as_ref(), &e).await;
            Err(e)
        }
    }
}

async fn record_sync_failure(
    db: &Db,
    account_id: i64,
    cursor: Option<&SyncCursor>,
    err: &AppError,
) {
    // Never clobber last_error when aborting due to a concurrent sync conflict;
    // on deterministic stale-token rejection from Ready or Initializing,
    // transition atomically to NeedsResync via CAS so the next run performs a
    // full resync instead of wedging forever.
    if matches!(err, AppError::SyncTokenRejected(_))
        && let Some(cursor) = cursor
        && matches!(
            cursor.state,
            SyncState::Ready { .. } | SyncState::Initializing { .. }
        )
    {
        match db
            .mark_needs_resync_if_cursor(account_id, cursor, Some(&err.to_string()))
            .await
        {
            Ok(_) => {
                tracing::warn!(
                    account_id,
                    sync_error = %err,
                    "upstream rejected sync/resume token; transitioned account to needs_resync"
                );
            }
            Err(AppError::SyncConflict) => {
                tracing::debug!(
                    account_id,
                    sync_error = %err,
                    "skipping needs_resync transition after concurrent sync update"
                );
            }
            Err(db_err) => {
                tracing::warn!(
                    account_id,
                    sync_error = %err,
                    db_error = %db_err,
                    "failed to transition account to needs_resync after token rejection"
                );
            }
        }
    } else if !matches!(err, AppError::SyncConflict) {
        let write_res = match cursor {
            Some(cursor) => db
                .set_sync_error_if_version(account_id, cursor.version, &err.to_string())
                .await
                .map(|_| ()),
            None => db.set_sync_error(account_id, &err.to_string()).await,
        };
        if let Err(db_err) = write_res {
            tracing::warn!(
                account_id,
                sync_error = %err,
                db_error = %db_err,
                "failed to persist sync error"
            );
        }
    }
}
