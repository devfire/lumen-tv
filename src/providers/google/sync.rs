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

use tokio_util::sync::CancellationToken;

use crate::db::Db;
use crate::error::AppResult;
use crate::providers::sync::{CachePurgeTarget, SyncReport, SyncRun};

use engine::Ctx;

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
    let mut run = SyncRun::start(db, account_id, cache_purge).await?;
    let result = Ctx {
        sync: &mut run,
        source,
        cancel,
    }
    .run()
    .await;
    run.finish(result).await
}
