//! Core init and delta paging state machine for Google library sync.

use std::collections::HashSet;

use tokio_util::sync::CancellationToken;

use crate::cache::purge_cache_files;
use crate::db::Db;
use crate::db::sync::{DeltaCycle, SyncCursor, SyncGenerationOp, SyncState};
use crate::error::{AppError, AppResult};

use super::super::parse::LibraryPage;
use super::{CachePurgeTarget, LibrarySource, SyncReport};

const MAX_DELTA_CYCLES: usize = 10;
pub(super) const MAX_PAGES_PER_RUN: usize = 1_000;

enum InitMode {
    Fresh {
        generation: i64,
    },
    Resume {
        resume_token: String,
        pending_sync_token: Option<String>,
        generation: i64,
    },
}

fn next_delta_state(
    old_sync: &str,
    new_sync: &str,
    resume_token: &str,
    trigger_next: bool,
) -> SyncState {
    if resume_token.is_empty() {
        SyncState::Ready {
            sync_token: new_sync.to_string(),
            cycle: None,
        }
    } else {
        SyncState::Ready {
            sync_token: old_sync.to_string(),
            cycle: Some(DeltaCycle {
                resume_token: resume_token.to_string(),
                pending_sync_token: new_sync.to_string(),
                trigger_next,
            }),
        }
    }
}

pub(super) struct Ctx<'a> {
    pub(super) db: &'a Db,
    pub(super) source: &'a dyn LibrarySource,
    pub(super) account_id: i64,
    pub(super) cancel: &'a CancellationToken,
    pub(super) cache_purge: Option<CachePurgeTarget>,
    pub(super) cursor: Option<SyncCursor>,
    pub(super) report: SyncReport,
}

impl Ctx<'_> {
    pub(super) async fn run(&mut self) -> AppResult<()> {
        let cursor = self.db.load_sync_cursor(self.account_id).await?;
        let initial_state = cursor.state.clone();
        let current_generation = cursor.sync_generation;
        self.cursor = Some(cursor);
        match initial_state {
            SyncState::Uninitialized | SyncState::NeedsResync => {
                let next_generation = current_generation
                    .checked_add(1)
                    .ok_or_else(|| AppError::Internal("sync_generation overflow".to_string()))?;
                self.init(InitMode::Fresh {
                    generation: next_generation,
                })
                .await
            }
            SyncState::Initializing {
                resume_token,
                pending_sync_token,
            } => {
                self.init(InitMode::Resume {
                    resume_token,
                    pending_sync_token,
                    generation: current_generation,
                })
                .await
            }
            SyncState::Ready { sync_token, cycle } => self.delta(sync_token, cycle).await,
        }
    }

    fn check_page_budget(&self) -> AppResult<()> {
        if self.report.pages >= MAX_PAGES_PER_RUN {
            return Err(AppError::Upstream(format!(
                "sync aborted: exceeded {MAX_PAGES_PER_RUN} pages in one run"
            )));
        }
        Ok(())
    }

    async fn apply(
        &mut self,
        page: &LibraryPage,
        next: &SyncState,
        gen_op: SyncGenerationOp,
    ) -> AppResult<()> {
        let expected = self
            .cursor
            .as_ref()
            .ok_or_else(|| AppError::Internal("sync cursor missing before apply".to_string()))?;
        let commit = self
            .db
            .apply_sync_page(
                self.account_id,
                expected,
                &page.items,
                &page.deletions,
                next,
                gen_op,
                &page.collections,
                &page.collection_deletions,
            )
            .await?;
        self.cursor = Some(commit.cursor);
        self.report.pages = self.report.pages.saturating_add(1);
        self.report.items = self.report.items.saturating_add(page.items.len());
        self.report.items_skipped = self.report.items_skipped.saturating_add(page.items_skipped);
        self.report.collections = self
            .report
            .collections
            .saturating_add(page.collections.len());
        self.report.collections_skipped = self
            .report
            .collections_skipped
            .saturating_add(page.collections_skipped);
        let swept = usize::try_from(commit.swept_items).unwrap_or(usize::MAX);
        self.report.deletions = self
            .report
            .deletions
            .saturating_add(page.deletions.len())
            .saturating_add(swept);
        self.report.collection_deletions = self
            .report
            .collection_deletions
            .saturating_add(page.collection_deletions.len());
        let swept_albums = usize::try_from(commit.swept_albums).unwrap_or(usize::MAX);
        self.report.swept_albums = self.report.swept_albums.saturating_add(swept_albums);
        if !commit.purged_cache_files.is_empty() {
            let unlinked = match &self.cache_purge {
                Some(CachePurgeTarget::Live(cache)) => {
                    cache.purge_files(&commit.purged_cache_files).await
                }
                Some(CachePurgeTarget::Dir(dir)) => {
                    purge_cache_files(dir, &commit.purged_cache_files).await
                }
                None => 0,
            };
            tracing::debug!(
                account_id = self.account_id,
                purged_entries = commit.purged_cache_files.len(),
                unlinked_files = unlinked,
                "purged cached images for deleted or ineligible media items"
            );
        }
        if commit.swept_items > 0 {
            tracing::info!(
                account_id = self.account_id,
                swept_items = commit.swept_items,
                "swept stale media items absent from full resync"
            );
        }
        if commit.swept_albums > 0 {
            tracing::info!(
                account_id = self.account_id,
                swept_albums = commit.swept_albums,
                "swept stale albums absent from full resync"
            );
        }
        if page.items_skipped > 0 {
            tracing::warn!(
                account_id = self.account_id,
                page = self.report.pages,
                items_skipped = page.items_skipped,
                "sync page skipped unparsable media items"
            );
        }
        if page.collections_skipped > 0 {
            tracing::warn!(
                account_id = self.account_id,
                page = self.report.pages,
                collections_skipped = page.collections_skipped,
                "sync page skipped unparsable collections"
            );
        }
        Ok(())
    }

    /// Init path: one `state` call (only when starting fresh), then
    /// `page_init` paging until the resume token runs dry. Every page stamps
    /// items with `generation`, and the final page atomically sweeps rows with
    /// an older generation when transitioning to `Ready`.
    async fn init(&mut self, mode: InitMode) -> AppResult<()> {
        let mut seen_resumes = HashSet::new();
        let (generation, mut resume, mut pending_sync) = match mode {
            InitMode::Fresh { generation } => {
                if self.cancel.is_cancelled() {
                    self.report.state = "paused (shutdown)".to_string();
                    return Ok(());
                }
                self.check_page_budget()?;
                let page = match self.source.state("", self.cancel).await {
                    Ok(page) => page,
                    Err(AppError::Cancelled) => {
                        self.report.state = "paused (shutdown)".to_string();
                        return Ok(());
                    }
                    Err(e) => return Err(e),
                };
                let pending_sync = (!page.sync_token.is_empty()).then(|| page.sync_token.clone());
                let resume = self
                    .apply_init_page(&page, pending_sync.clone(), generation)
                    .await?;
                if resume.is_empty() {
                    return self.finish_init(pending_sync);
                }
                (generation, resume, pending_sync)
            }
            InitMode::Resume {
                resume_token,
                pending_sync_token,
                generation,
            } => (generation, resume_token, pending_sync_token),
        };
        loop {
            if self.cancel.is_cancelled() {
                self.report.state = "paused (shutdown)".to_string();
                return Ok(());
            }
            seen_resumes.insert(resume.clone());
            self.check_page_budget()?;
            let page = match self.source.page_init(&resume, self.cancel).await {
                Ok(page) => page,
                Err(AppError::Cancelled) => {
                    self.report.state = "paused (shutdown)".to_string();
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            if !page.resume_token.is_empty() && seen_resumes.contains(&page.resume_token) {
                return Err(AppError::Upstream(
                    "sync aborted: resume token did not advance".to_string(),
                ));
            }
            resume = self
                .apply_init_page(&page, pending_sync.clone(), generation)
                .await?;
            if resume.is_empty() {
                return self.finish_init(pending_sync.take());
            }
        }
    }

    /// Apply one init page; returns the next resume token ("" when done).
    async fn apply_init_page(
        &mut self,
        page: &LibraryPage,
        pending_sync: Option<String>,
        generation: i64,
    ) -> AppResult<String> {
        let pending_sync = pending_sync.filter(|s| !s.is_empty());
        let (next, gen_op) = if page.resume_token.is_empty() {
            match pending_sync {
                Some(sync_token) => (
                    SyncState::Ready {
                        sync_token,
                        cycle: None,
                    },
                    SyncGenerationOp::StampAndSweep { generation },
                ),
                None => (
                    SyncState::NeedsResync,
                    SyncGenerationOp::Stamp { generation },
                ),
            }
        } else {
            (
                SyncState::Initializing {
                    resume_token: page.resume_token.clone(),
                    pending_sync_token: pending_sync,
                },
                SyncGenerationOp::Stamp { generation },
            )
        };
        self.apply(page, &next, gen_op).await?;
        Ok(page.resume_token.clone())
    }

    fn finish_init(&mut self, pending_sync: Option<String>) -> AppResult<()> {
        match pending_sync {
            Some(sync) if !sync.is_empty() => {
                self.report.state = format!("ready (sync token {} chars)", sync.len());
                Ok(())
            }
            _ => Err(AppError::Upstream(
                "init completed without a sync token; next run will resync".to_string(),
            )),
        }
    }

    /// Delta path: cycles of `state` + `page` paging while the server sets
    /// `trigger_next`, bounded and cycle-guarded. Mid-cycle progress is
    /// persisted in `SyncState::Ready { cycle: Some(...) }` so errors,
    /// cancellations, and page-budget stops resume from the last committed
    /// page instead of restarting the cycle from `state(old_sync_token)`.
    async fn delta(
        &mut self,
        mut sync_token: String,
        mut pending_cycle: Option<DeltaCycle>,
    ) -> AppResult<()> {
        for _cycle in 0..MAX_DELTA_CYCLES {
            let (new_sync, trigger, mut resume) = match pending_cycle.take() {
                Some(cycle) => (
                    cycle.pending_sync_token,
                    cycle.trigger_next,
                    cycle.resume_token,
                ),
                None => {
                    if self.cancel.is_cancelled() {
                        self.report.state = "paused (shutdown)".to_string();
                        return Ok(());
                    }
                    self.check_page_budget()?;
                    let page = match self.source.state(&sync_token, self.cancel).await {
                        Ok(page) => page,
                        Err(AppError::Cancelled) => {
                            self.report.state = "paused (shutdown)".to_string();
                            return Ok(());
                        }
                        Err(e) => return Err(e),
                    };
                    let trigger = page.trigger_next;
                    let new_sync = if page.sync_token.is_empty() {
                        sync_token.clone()
                    } else {
                        page.sync_token.clone()
                    };
                    let resume = page.resume_token.clone();
                    let next = next_delta_state(&sync_token, &new_sync, &resume, trigger);
                    self.apply(&page, &next, SyncGenerationOp::Preserve).await?;
                    (new_sync, trigger, resume)
                }
            };

            // Page within the cycle using the *old* sync token as context.
            let mut seen_resumes = HashSet::new();
            while !resume.is_empty() {
                if self.cancel.is_cancelled() {
                    self.report.state = "paused (shutdown)".to_string();
                    return Ok(());
                }
                seen_resumes.insert(resume.clone());
                self.check_page_budget()?;
                let p = match self.source.page(&resume, &sync_token, self.cancel).await {
                    Ok(page) => page,
                    Err(AppError::Cancelled) => {
                        self.report.state = "paused (shutdown)".to_string();
                        return Ok(());
                    }
                    Err(e) => return Err(e),
                };
                if !p.resume_token.is_empty() && seen_resumes.contains(&p.resume_token) {
                    return Err(AppError::Upstream(
                        "sync aborted: resume token did not advance".to_string(),
                    ));
                }
                resume = p.resume_token.clone();
                let next = next_delta_state(&sync_token, &new_sync, &resume, trigger);
                self.apply(&p, &next, SyncGenerationOp::Preserve).await?;
            }

            if !trigger {
                self.report.state = format!("ready (sync token {} chars)", new_sync.len());
                return Ok(());
            }
            if new_sync == sync_token {
                return Err(AppError::Upstream(
                    "sync aborted: sync token unchanged across a cycle that claims more data"
                        .to_string(),
                ));
            }
            sync_token = new_sync;
        }
        Err(AppError::Upstream(format!(
            "sync aborted: exceeded {MAX_DELTA_CYCLES} delta cycles in one run"
        )))
    }
}
