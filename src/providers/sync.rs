//! Provider-neutral library sync: the account lifecycle, page commits and the
//! one failure and cancellation policy. Each provider adds only its credential
//! decoding and paging loop.

pub(crate) mod lifecycle;

use std::path::PathBuf;

use crate::cache::{PassThroughCache, purge_cache_files};
use crate::db::Db;
use crate::db::sync::{PurgedCacheFile, SyncCursor, SyncGenerationOp, SyncState};
use crate::error::{AppError, AppResult};

use super::google::parse::LibraryPage;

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

impl CachePurgeTarget {
    /// Best-effort unlink; returns the number of files removed.
    async fn purge(&self, files: &[PurgedCacheFile]) -> usize {
        match self {
            Self::Live(cache) => cache.purge_files(files).await,
            Self::Dir(dir) => purge_cache_files(dir, files).await,
        }
    }
}

pub(crate) fn next_generation(current: i64) -> AppResult<i64> {
    current
        .checked_add(1)
        .ok_or_else(|| AppError::Internal("sync_generation overflow".to_string()))
}

/// One account's in-flight sync run: the cursor it advances and what it has
/// done so far.
pub(crate) struct SyncRun<'a> {
    pub(crate) db: &'a Db,
    pub(crate) account_id: i64,
    cache_purge: Option<CachePurgeTarget>,
    pub(crate) cursor: SyncCursor,
    pub(crate) report: SyncReport,
}

impl<'a> SyncRun<'a> {
    pub(crate) async fn start(
        db: &'a Db,
        account_id: i64,
        cache_purge: Option<CachePurgeTarget>,
    ) -> AppResult<Self> {
        match db.load_sync_cursor(account_id).await {
            Ok(cursor) => Ok(Self {
                db,
                account_id,
                cache_purge,
                cursor,
                report: SyncReport::default(),
            }),
            Err(err) => {
                record_failure(db, account_id, None, &err).await;
                Err(err)
            }
        }
    }

    /// Commit one page and the state that follows it, then unlink purged cache
    /// files and account for the page in the report.
    pub(crate) async fn commit(
        &mut self,
        page: &LibraryPage,
        next: &SyncState,
        gen_op: SyncGenerationOp,
    ) -> AppResult<()> {
        let account_id = self.account_id;
        let commit = self
            .db
            .apply_sync_page(
                account_id,
                &self.cursor,
                &page.items,
                &page.deletions,
                next,
                gen_op,
                &page.collections,
                &page.collection_deletions,
            )
            .await?;
        self.cursor = commit.cursor;

        let report = &mut self.report;
        report.pages = report.pages.saturating_add(1);
        report.items = report.items.saturating_add(page.items.len());
        report.items_skipped = report.items_skipped.saturating_add(page.items_skipped);
        report.collections = report.collections.saturating_add(page.collections.len());
        report.collections_skipped = report
            .collections_skipped
            .saturating_add(page.collections_skipped);
        report.deletions = report
            .deletions
            .saturating_add(page.deletions.len())
            .saturating_add(usize::try_from(commit.swept_items).unwrap_or(usize::MAX));
        report.collection_deletions = report
            .collection_deletions
            .saturating_add(page.collection_deletions.len());
        report.swept_albums = report
            .swept_albums
            .saturating_add(usize::try_from(commit.swept_albums).unwrap_or(usize::MAX));

        if !commit.purged_cache_files.is_empty() {
            let unlinked = match &self.cache_purge {
                Some(target) => target.purge(&commit.purged_cache_files).await,
                None => 0,
            };
            tracing::debug!(
                account_id,
                purged_entries = commit.purged_cache_files.len(),
                unlinked_files = unlinked,
                "purged cached images for deleted or ineligible media items"
            );
        }
        if commit.swept_items > 0 {
            tracing::info!(
                account_id,
                swept_items = commit.swept_items,
                "swept stale media items absent from full resync"
            );
        }
        if commit.swept_albums > 0 {
            tracing::info!(
                account_id,
                swept_albums = commit.swept_albums,
                "swept stale albums absent from full resync"
            );
        }
        if page.items_skipped > 0 {
            tracing::warn!(
                account_id,
                page = self.report.pages,
                items_skipped = page.items_skipped,
                "sync page skipped unparsable media items"
            );
        }
        if page.collections_skipped > 0 {
            tracing::warn!(
                account_id,
                page = self.report.pages,
                collections_skipped = page.collections_skipped,
                "sync page skipped unparsable collections"
            );
        }
        Ok(())
    }

    /// End the run. [`AppError::Cancelled`] is a graceful shutdown, not a
    /// failure: committed pages stand and the next run resumes after them.
    /// Any other error is recorded in `sync_state` and returned.
    pub(crate) async fn finish(self, result: AppResult<()>) -> AppResult<SyncReport> {
        let Self {
            db,
            account_id,
            cache_purge: _,
            cursor,
            mut report,
        } = self;
        match result {
            Ok(()) => {}
            Err(AppError::Cancelled) => report.state = "paused (shutdown)".to_string(),
            Err(err) => {
                record_failure(db, account_id, Some(&cursor), &err).await;
                return Err(err);
            }
        }
        if report.items_skipped > 0 || report.collections_skipped > 0 {
            tracing::warn!(
                account_id,
                pages = report.pages,
                items = report.items,
                items_skipped = report.items_skipped,
                collections = report.collections,
                collections_skipped = report.collections_skipped,
                deletions = report.deletions,
                collection_deletions = report.collection_deletions,
                swept_albums = report.swept_albums,
                "sync completed with skipped items or collections"
            );
        }
        Ok(report)
    }
}

async fn record_failure(db: &Db, account_id: i64, cursor: Option<&SyncCursor>, err: &AppError) {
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
