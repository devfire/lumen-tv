//! Core init and delta paging state machine for Google library sync.

use std::collections::HashSet;

use tokio_util::sync::CancellationToken;

use crate::db::sync::{DeltaCycle, SyncGenerationOp, SyncState};
use crate::model::LibraryPage;
use crate::providers::error::{SyncError, SyncResult};
use crate::providers::sync::{SyncRun, next_generation};

use super::LibrarySource;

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

pub(super) struct Ctx<'r, 'a> {
    pub(super) sync: &'r mut SyncRun<'a>,
    pub(super) source: &'a dyn LibrarySource,
    pub(super) cancel: &'a CancellationToken,
}

impl Ctx<'_, '_> {
    pub(super) async fn run(&mut self) -> SyncResult<()> {
        let current_generation = self.sync.cursor.sync_generation;
        match self.sync.cursor.state.clone() {
            SyncState::Uninitialized | SyncState::NeedsResync => {
                self.init(InitMode::Fresh {
                    generation: next_generation(current_generation)?,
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

    /// Stop at a page boundary on shutdown or an exhausted page budget.
    fn before_page(&self) -> SyncResult<()> {
        if self.cancel.is_cancelled() {
            return Err(SyncError::Cancelled);
        }
        if self.sync.report.pages >= MAX_PAGES_PER_RUN {
            return Err(SyncError::Upstream(format!(
                "sync aborted: exceeded {MAX_PAGES_PER_RUN} pages in one run"
            )));
        }
        Ok(())
    }
    /// Init path: one `state` call (only when starting fresh), then
    /// `page_init` paging until the resume token runs dry. Every page stamps
    /// items with `generation`, and the final page atomically sweeps rows with
    /// an older generation when transitioning to `Ready`.
    async fn init(&mut self, mode: InitMode) -> SyncResult<()> {
        let mut seen_resumes = HashSet::new();
        let (generation, mut resume, mut pending_sync) = match mode {
            InitMode::Fresh { generation } => {
                self.before_page()?;
                let page = self.source.state("", self.cancel).await?;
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
            seen_resumes.insert(resume.clone());
            self.before_page()?;
            let page = self.source.page_init(&resume, self.cancel).await?;
            if !page.resume_token.is_empty() && seen_resumes.contains(&page.resume_token) {
                return Err(SyncError::Upstream(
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
    ) -> SyncResult<String> {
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
        self.sync.commit(page, &next, gen_op).await?;
        Ok(page.resume_token.clone())
    }

    fn finish_init(&mut self, pending_sync: Option<String>) -> SyncResult<()> {
        match pending_sync {
            Some(sync) if !sync.is_empty() => {
                self.sync.report.state = format!("ready (sync token {} chars)", sync.len());
                Ok(())
            }
            _ => Err(SyncError::Upstream(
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
    ) -> SyncResult<()> {
        for _cycle in 0..MAX_DELTA_CYCLES {
            let (new_sync, trigger, mut resume) = match pending_cycle.take() {
                Some(cycle) => (
                    cycle.pending_sync_token,
                    cycle.trigger_next,
                    cycle.resume_token,
                ),
                None => {
                    self.before_page()?;
                    let page = self.source.state(&sync_token, self.cancel).await?;
                    let trigger = page.trigger_next;
                    let new_sync = if page.sync_token.is_empty() {
                        sync_token.clone()
                    } else {
                        page.sync_token.clone()
                    };
                    let resume = page.resume_token.clone();
                    let next = next_delta_state(&sync_token, &new_sync, &resume, trigger);
                    self.sync
                        .commit(&page, &next, SyncGenerationOp::Preserve)
                        .await?;
                    (new_sync, trigger, resume)
                }
            };

            // Page within the cycle using the *old* sync token as context.
            let mut seen_resumes = HashSet::new();
            while !resume.is_empty() {
                seen_resumes.insert(resume.clone());
                self.before_page()?;
                let p = self.source.page(&resume, &sync_token, self.cancel).await?;
                if !p.resume_token.is_empty() && seen_resumes.contains(&p.resume_token) {
                    return Err(SyncError::Upstream(
                        "sync aborted: resume token did not advance".to_string(),
                    ));
                }
                resume = p.resume_token.clone();
                let next = next_delta_state(&sync_token, &new_sync, &resume, trigger);
                self.sync
                    .commit(&p, &next, SyncGenerationOp::Preserve)
                    .await?;
            }

            if !trigger {
                self.sync.report.state = format!("ready (sync token {} chars)", new_sync.len());
                return Ok(());
            }
            if new_sync == sync_token {
                return Err(SyncError::Upstream(
                    "sync aborted: sync token unchanged across a cycle that claims more data"
                        .to_string(),
                ));
            }
            sync_token = new_sync;
        }
        Err(SyncError::Upstream(format!(
            "sync aborted: exceeded {MAX_DELTA_CYCLES} delta cycles in one run"
        )))
    }
}
