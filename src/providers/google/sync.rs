//! Library sync engine: drives the persisted state machine through the
//! Google library RPCs (init paging, then delta cycles), applying every
//! page transactionally via `Db::apply_sync_page`.
//!
//! Guards (PLAN.md, from gpmc `client.py`): at most 10 delta cycles and
//! 1,000 pages per run; abort if a resume token repeats; abort if a delta
//! cycle claims more data (`trigger_next`) but the sync token did not
//! change.

use std::collections::HashSet;
use std::path::PathBuf;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::cache::{PassThroughCache, purge_cache_files};
use crate::crypto::{MasterKey, SecretText, sha256_hex};
use crate::db::Db;
use crate::db::accounts::AccountStatus;
use crate::db::sync::{DeltaCycle, SyncCursor, SyncGenerationOp, SyncState};
use crate::error::{AppError, AppResult};

use super::api::GoogleApi;
use super::auth::AccountAuth;
use super::parse::LibraryPage;

const MAX_DELTA_CYCLES: usize = 10;
const MAX_PAGES_PER_RUN: usize = 1_000;

/// The three library calls the engine needs. Implemented by
/// [`GoogleLibrary`] in production and by scripted fakes in tests.
#[async_trait]
pub trait LibrarySource: Send + Sync {
    async fn state(&self, sync_token: &str, cancel: &CancellationToken) -> AppResult<LibraryPage>;
    async fn page_init(
        &self,
        resume_token: &str,
        cancel: &CancellationToken,
    ) -> AppResult<LibraryPage>;
    async fn page(
        &self,
        resume_token: &str,
        sync_token: &str,
        cancel: &CancellationToken,
    ) -> AppResult<LibraryPage>;
}

/// Production `LibrarySource`: `GoogleApi` calls bound to one account's
/// bearer provider.
pub struct GoogleLibrary<'a> {
    api: &'a GoogleApi,
    auth: &'a AccountAuth,
}

impl<'a> GoogleLibrary<'a> {
    pub fn new(api: &'a GoogleApi, auth: &'a AccountAuth) -> Self {
        Self { api, auth }
    }
}

#[async_trait]
impl LibrarySource for GoogleLibrary<'_> {
    async fn state(&self, sync_token: &str, cancel: &CancellationToken) -> AppResult<LibraryPage> {
        self.api.library_state(self.auth, sync_token, cancel).await
    }

    async fn page_init(
        &self,
        resume_token: &str,
        cancel: &CancellationToken,
    ) -> AppResult<LibraryPage> {
        self.api
            .library_page_init(self.auth, resume_token, cancel)
            .await
    }

    async fn page(
        &self,
        resume_token: &str,
        sync_token: &str,
        cancel: &CancellationToken,
    ) -> AppResult<LibraryPage> {
        self.api
            .library_page(self.auth, resume_token, sync_token, cancel)
            .await
    }
}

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

/// Decrypted, validated credentials needed to authenticate a Google account's
/// library sync calls.
#[derive(Debug)]
pub struct AccountCredentials {
    pub email: String,
    pub master_token: SecretText,
    pub android_id: String,
    pub secret_generation: i64,
    pub secret_fingerprint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncPhase {
    BeforeSyncing,
    Syncing,
}

/// Compute the [`AccountStatus`] to persist after a sync attempt fails, or
/// `None` if `accounts.status` should be left untouched.
///
/// - [`AppError::NeedsRelink`] always transitions the account to
///   [`AccountStatus::NeedsRelink`].
/// - [`AppError::SyncConflict`] leaves the status untouched so a losing
///   concurrent sync does not clobber the active/relinked account status.
/// - Any other error leaves the status untouched when [`AccountStatus::Syncing`]
///   was never entered (e.g. local secret decryption failed, or the account was
///   already in [`AccountStatus::NeedsRelink`]).
/// - When [`AccountStatus::Syncing`] was entered from [`AccountStatus::Ok`] or
///   a stale [`AccountStatus::Syncing`], a non-relink failure restores
///   [`AccountStatus::Ok`].
fn status_after_sync_error(
    prior_status: AccountStatus,
    phase: SyncPhase,
    err: &AppError,
) -> Option<AccountStatus> {
    match err {
        AppError::NeedsRelink => Some(AccountStatus::NeedsRelink),
        AppError::SyncConflict => None,
        AppError::Config(_)
        | AppError::Db(_)
        | AppError::Migrate(_)
        | AppError::Io(_)
        | AppError::Crypto(_)
        | AppError::BadRequest(_)
        | AppError::Forbidden(_)
        | AppError::Unauthorized(_)
        | AppError::NotFound
        | AppError::MethodNotAllowed
        | AppError::PayloadTooLarge(_)
        | AppError::UnsupportedMediaType(_)
        | AppError::CacheLocked
        | AppError::PairingExpired
        | AppError::PairingLocked
        | AppError::PairingAlreadyApproved
        | AppError::RateLimited { .. }
        | AppError::Cancelled
        | AppError::SyncTokenRejected(_)
        | AppError::Upstream(_)
        | AppError::Internal(_) => match phase {
            SyncPhase::BeforeSyncing => None,
            SyncPhase::Syncing => match prior_status {
                AccountStatus::NeedsRelink => Some(AccountStatus::NeedsRelink),
                AccountStatus::Ok | AccountStatus::Syncing => Some(AccountStatus::Ok),
            },
        },
    }
}

/// Run one account's sync lifecycle: load and validate credentials, manage
/// `accounts.status` transitions (guarded by `secret_generation` so a stale
/// in-flight sync cannot clobber a freshly relinked account), and invoke
/// `run_sync` to execute paging.
///
/// - Local credential checks (master token decryption, `email`, `android_id`)
///   run before entering [`AccountStatus::Syncing`], so local failures leave
///   `accounts.status` untouched.
/// - Accounts already in [`AccountStatus::NeedsRelink`] are not overwritten
///   with [`AccountStatus::Syncing`] during the sync attempt; they transition
///   to [`AccountStatus::Ok`] only on success and remain
///   [`AccountStatus::NeedsRelink`] on any error.
/// - Accounts in [`AccountStatus::Ok`] (or a stale [`AccountStatus::Syncing`])
///   enter [`AccountStatus::Syncing`], transition to [`AccountStatus::Ok`] on
///   success or non-relink failure, and transition to
///   [`AccountStatus::NeedsRelink`] on [`AppError::NeedsRelink`].
pub async fn sync_account_lifecycle<F, Fut>(
    db: &Db,
    account_id: i64,
    key: &MasterKey,
    run_sync: F,
) -> AppResult<SyncReport>
where
    F: FnOnce(AccountCredentials) -> Fut,
    Fut: Future<Output = AppResult<SyncReport>>,
{
    let account = db
        .get_account(account_id)
        .await?
        .ok_or(AppError::NotFound)?;
    let prior_status = account.status;
    let secret_generation = account.secret_generation;
    let mut phase = SyncPhase::BeforeSyncing;

    let result: AppResult<SyncReport> = async {
        let secret_fingerprint = account
            .secret_enc
            .as_deref()
            .map(sha256_hex)
            .unwrap_or_default();
        let master_token = account.master_token(key)?;
        let email = account
            .email
            .clone()
            .filter(|e| !e.is_empty())
            .ok_or_else(|| AppError::Internal("stored account has no email".to_string()))?;
        let android_id = account
            .android_id
            .clone()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| AppError::Internal("stored account has no android_id".to_string()))?;

        if prior_status != AccountStatus::NeedsRelink {
            let updated = db
                .set_account_status_if_generation(
                    account.id,
                    secret_generation,
                    AccountStatus::Syncing,
                )
                .await?;
            if !updated {
                return Err(AppError::SyncConflict);
            }
            phase = SyncPhase::Syncing;
        }

        run_sync(AccountCredentials {
            email,
            master_token,
            android_id,
            secret_generation,
            secret_fingerprint,
        })
        .await
    }
    .await;

    match result {
        Ok(report) => {
            let updated = db
                .set_account_status_if_generation(account.id, secret_generation, AccountStatus::Ok)
                .await?;
            if !updated {
                tracing::debug!(
                    account_id = account.id,
                    secret_generation,
                    "skipping post-sync ok status update after concurrent relink"
                );
            }
            Ok(report)
        }
        Err(err) => {
            if let Some(next_status) = status_after_sync_error(prior_status, phase, &err) {
                match db
                    .set_account_status_if_generation(account.id, secret_generation, next_status)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::info!(
                            account_id = account.id,
                            secret_generation,
                            next_status = next_status.as_str(),
                            sync_error = %err,
                            "ignoring stale account status transition after concurrent relink"
                        );
                    }
                    Err(db_err) => {
                        tracing::error!(
                            account_id = account.id,
                            sync_error = %err,
                            db_error = %db_err,
                            "failed to update account status after sync error"
                        );
                        return Err(db_err);
                    }
                }
            }
            Err(err)
        }
    }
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
    let result = ctx.run().await;
    match result {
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
            // Never clobber last_error when aborting due to a concurrent sync
            // conflict; on deterministic stale-token rejection from Ready or
            // Initializing, transition atomically to NeedsResync via CAS so the
            // next run performs a full resync instead of wedging forever.
            if matches!(e, AppError::SyncTokenRejected(_))
                && let Some(cursor) = &ctx.cursor
                && matches!(
                    cursor.state,
                    SyncState::Ready { .. } | SyncState::Initializing { .. }
                )
            {
                match db
                    .mark_needs_resync_if_cursor(account_id, cursor, Some(&e.to_string()))
                    .await
                {
                    Ok(_) => {
                        tracing::warn!(
                            account_id,
                            sync_error = %e,
                            "upstream rejected sync/resume token; transitioned account to needs_resync"
                        );
                    }
                    Err(AppError::SyncConflict) => {
                        tracing::debug!(
                            account_id,
                            sync_error = %e,
                            "skipping needs_resync transition after concurrent sync update"
                        );
                    }
                    Err(db_err) => {
                        tracing::warn!(
                            account_id,
                            sync_error = %e,
                            db_error = %db_err,
                            "failed to transition account to needs_resync after token rejection"
                        );
                    }
                }
            } else if !matches!(e, AppError::SyncConflict) {
                let write_res = match &ctx.cursor {
                    Some(cursor) => db
                        .set_sync_error_if_version(account_id, cursor.version, &e.to_string())
                        .await
                        .map(|_| ()),
                    None => db.set_sync_error(account_id, &e.to_string()).await,
                };
                if let Err(db_err) = write_res {
                    tracing::warn!(
                        account_id,
                        sync_error = %e,
                        db_error = %db_err,
                        "failed to persist sync error"
                    );
                }
            }
            Err(e)
        }
    }
}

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

struct Ctx<'a> {
    db: &'a Db,
    source: &'a dyn LibrarySource,
    account_id: i64,
    cancel: &'a CancellationToken,
    cache_purge: Option<CachePurgeTarget>,
    cursor: Option<SyncCursor>,
    report: SyncReport,
}

impl Ctx<'_> {
    async fn run(&mut self) -> AppResult<()> {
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
        self.report.pages += 1;
        self.report.items += page.items.len();
        self.report.items_skipped += page.items_skipped;
        self.report.collections += page.collections.len();
        self.report.collections_skipped += page.collections_skipped;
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

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use super::*;
    use crate::providers::google::parse::{MediaItem, MediaKind};

    #[derive(Default)]
    struct FakeSource {
        states: Mutex<VecDeque<AppResult<LibraryPage>>>,
        inits: Mutex<VecDeque<AppResult<LibraryPage>>>,
        pages: Mutex<VecDeque<AppResult<LibraryPage>>>,
        state_calls: Mutex<Vec<String>>,
        page_calls: Mutex<Vec<(String, String)>>,
    }

    impl FakeSource {
        fn take(queue: &Mutex<VecDeque<AppResult<LibraryPage>>>) -> AppResult<LibraryPage> {
            queue
                .lock()
                .expect("lock")
                .pop_front()
                .unwrap_or_else(|| Err(AppError::Upstream("fake: unexpected call".to_string())))
        }
    }

    #[async_trait]
    impl LibrarySource for FakeSource {
        async fn state(&self, sync: &str, _cancel: &CancellationToken) -> AppResult<LibraryPage> {
            self.state_calls.lock().expect("l").push(sync.to_string());
            Self::take(&self.states)
        }
        async fn page_init(
            &self,
            _resume: &str,
            _cancel: &CancellationToken,
        ) -> AppResult<LibraryPage> {
            Self::take(&self.inits)
        }
        async fn page(
            &self,
            resume: &str,
            sync: &str,
            _cancel: &CancellationToken,
        ) -> AppResult<LibraryPage> {
            self.page_calls
                .lock()
                .expect("l")
                .push((resume.to_string(), sync.to_string()));
            Self::take(&self.pages)
        }
    }

    fn item(key: &str) -> MediaItem {
        MediaItem {
            media_key: key.to_string(),
            dedup_key: format!("dedup-{key}"),
            kind: MediaKind::Photo,
            file_name: format!("{key}.jpg"),
            width: Some(10),
            height: Some(10),
            utc_timestamp: 1,
            tz_offset: 0,
            size_bytes: 1,
            content_version: 1,
            is_trashed: false,
            is_archived: false,
            is_favorite: false,
            is_locked: false,
            location_name: None,
            collection_key: None,
        }
    }

    fn page(items: Vec<MediaItem>, resume: &str, sync: &str) -> LibraryPage {
        LibraryPage {
            resume_token: resume.to_string(),
            sync_token: sync.to_string(),
            trigger_next: false,
            items,
            items_skipped: 0,
            collections: vec![],
            collections_skipped: 0,
            deletions: vec![],
            collection_deletions: vec![],
        }
    }

    async fn test_db() -> (Db, i64) {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let id = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'a@b.c', 0)",
        )
        .execute(db.pool())
        .await
        .expect("account")
        .last_insert_rowid();
        (db, id)
    }

    async fn seed_ready(db: &Db, id: i64, items: &[MediaItem], sync_token: &str) -> SyncCursor {
        let initial = db.load_sync_cursor(id).await.expect("cursor");
        db.apply_sync_page(
            id,
            &initial,
            items,
            &[],
            &SyncState::Ready {
                sync_token: sync_token.to_string(),
                cycle: None,
            },
            SyncGenerationOp::Stamp { generation: 1 },
            &[],
            &[],
        )
        .await
        .expect("seed ready")
        .cursor
    }

    async fn item_count(db: &Db, id: i64) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM media_items WHERE account_id = ?")
            .bind(id)
            .fetch_one(db.pool())
            .await
            .expect("count")
    }

    async fn item_keys(db: &Db, id: i64) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT provider_key FROM media_items WHERE account_id = ? ORDER BY provider_key",
        )
        .bind(id)
        .fetch_all(db.pool())
        .await
        .expect("keys")
    }

    #[tokio::test]
    async fn init_two_pages_reaches_ready() {
        let (db, id) = test_db().await;
        let fake = FakeSource::default();
        fake.states.lock().expect("l").push_back(Ok(page(
            vec![item("K1"), item("K2")],
            "R1",
            "S1",
        )));
        fake.inits
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K3")], "", "")));
        let report = sync_account(&db, &fake, id).await.expect("sync");
        assert_eq!(report.pages, 2);
        assert_eq!(report.items, 3);
        assert_eq!(item_count(&db, id).await, 3);
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            }
        );
    }

    #[tokio::test]
    async fn crash_mid_init_resumes_from_committed_page() {
        let (db, id) = test_db().await;
        let fake = FakeSource::default();
        fake.states
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K1")], "R1", "S1")));
        fake.inits
            .lock()
            .expect("l")
            .push_back(Err(AppError::Upstream("boom".to_string())));
        assert!(sync_account(&db, &fake, id).await.is_err());
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Initializing {
                resume_token: "R1".to_string(),
                pending_sync_token: Some("S1".to_string()),
            }
        );
        assert_eq!(item_count(&db, id).await, 1);

        // Second run: no state call scripted — any state() call errors.
        let fake2 = FakeSource::default();
        fake2
            .inits
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K2")], "", "")));
        let report = sync_account(&db, &fake2, id).await.expect("resume sync");
        assert_eq!(report.items, 1);
        assert_eq!(item_count(&db, id).await, 2);
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            }
        );
    }

    #[tokio::test]
    async fn repeated_resume_token_aborts() {
        let (db, id) = test_db().await;
        let fake = FakeSource::default();
        fake.states
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![], "R1", "S1")));
        fake.inits
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![], "R1", "")));
        let err = sync_account(&db, &fake, id).await.expect_err("must abort");
        assert!(
            err.to_string().contains("resume token did not advance"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn delta_unchanged_sync_token_with_trigger_aborts() {
        let (db, id) = test_db().await;
        seed_ready(&db, id, &[], "S1").await;
        let fake = FakeSource::default();
        let mut p = page(vec![item("K9")], "", "S1");
        p.trigger_next = true;
        fake.states.lock().expect("l").push_back(Ok(p));
        let err = sync_account(&db, &fake, id).await.expect_err("must abort");
        assert!(err.to_string().contains("sync token unchanged"), "{err}");
    }

    #[tokio::test]
    async fn delta_applies_items_and_deletions() {
        let (db, id) = test_db().await;
        seed_ready(&db, id, &[item("OLD")], "S1").await;
        let fake = FakeSource::default();
        let mut p = page(vec![item("NEW")], "", "S2");
        p.deletions = vec!["OLD".to_string()];
        fake.states.lock().expect("l").push_back(Ok(p));
        let report = sync_account(&db, &fake, id).await.expect("delta");
        assert_eq!(report.deletions, 1);
        assert_eq!(item_count(&db, id).await, 1);
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S2".to_string(),
                cycle: None,
            }
        );
    }

    #[tokio::test]
    async fn crash_mid_delta_resumes_from_committed_page_without_replaying() {
        let (db, id) = test_db().await;
        seed_ready(&db, id, &[item("OLD")], "S1").await;

        // Run 1: page 1 and page 2 succeed, page 3 fails with an upstream error.
        let fake1 = FakeSource::default();
        fake1
            .states
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K1")], "R1", "S2")));
        fake1
            .pages
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K2")], "R2", "")));
        fake1
            .pages
            .lock()
            .expect("l")
            .push_back(Err(AppError::Upstream("503".to_string())));

        assert!(sync_account(&db, &fake1, id).await.is_err());
        // Sync token stays at S1 and mid-cycle progress (R2 -> S2) is persisted.
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: Some(DeltaCycle {
                    resume_token: "R2".to_string(),
                    pending_sync_token: "S2".to_string(),
                    trigger_next: false,
                }),
            }
        );

        // Run 2: resumes directly at page(R2, S1) with NO state() call or R1 replay.
        let fake2 = FakeSource::default();
        let mut p3 = page(vec![item("K3")], "", "");
        p3.deletions = vec!["OLD".to_string()];
        fake2.pages.lock().expect("l").push_back(Ok(p3));

        let report = sync_account(&db, &fake2, id).await.expect("resume delta");
        assert_eq!(report.pages, 1);
        assert_eq!(report.items, 1);
        assert_eq!(report.deletions, 1);
        assert!(fake2.state_calls.lock().expect("l").is_empty());
        assert_eq!(
            *fake2.page_calls.lock().expect("l"),
            vec![("R2".to_string(), "S1".to_string())]
        );
        assert_eq!(item_keys(&db, id).await, vec!["K1", "K2", "K3"]);
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S2".to_string(),
                cycle: None,
            }
        );
    }

    #[tokio::test]
    async fn init_without_sync_token_persists_needs_resync_and_resyncs_next_run() {
        let (db, id) = test_db().await;
        // Multi-page init with empty sync_token.
        let fake1 = FakeSource::default();
        fake1
            .states
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K1")], "R1", "")));
        fake1
            .inits
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K2")], "", "")));
        let err = sync_account(&db, &fake1, id)
            .await
            .expect_err("missing sync token must fail");
        assert!(err.to_string().contains("without a sync token"), "{err}");
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::NeedsResync
        );
        // Failed init (no sync token) must not prematurely sweep already-written rows.
        assert_eq!(item_keys(&db, id).await, vec!["K1", "K2"]);

        // Next run must enter init (calling page_init, NOT delta's page) and
        // sweep K2 since K2 is absent from the fresh listing [K1, K3].
        let fake2 = FakeSource::default();
        fake2
            .states
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K1")], "R2", "S1")));
        fake2
            .inits
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K3")], "", "")));
        let report = sync_account(&db, &fake2, id).await.expect("resync");
        assert_eq!(report.pages, 2);
        assert_eq!(report.deletions, 1);
        assert_eq!(*fake2.state_calls.lock().expect("l"), vec![""]);
        assert!(fake2.page_calls.lock().expect("l").is_empty());
        assert_eq!(item_keys(&db, id).await, vec!["K1", "K3"]);
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            }
        );
    }

    #[tokio::test]
    async fn init_single_page_without_sync_token_persists_needs_resync() {
        let (db, id) = test_db().await;
        let fake = FakeSource::default();
        fake.states
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K1")], "", "")));
        let err = sync_account(&db, &fake, id)
            .await
            .expect_err("missing sync token must fail");
        assert!(err.to_string().contains("without a sync token"), "{err}");
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::NeedsResync
        );
    }

    #[tokio::test]
    async fn init_multi_step_resume_cycle_aborts_immediately() {
        let (db, id) = test_db().await;
        let fake = FakeSource::default();
        fake.states
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![], "R1", "S1")));
        fake.inits
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![], "R2", "")));
        fake.inits
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![], "R1", "")));
        let err = sync_account(&db, &fake, id)
            .await
            .expect_err("A->B->A cycle must abort");
        assert!(
            err.to_string().contains("resume token did not advance"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn delta_multi_step_resume_cycle_aborts_and_preserves_sync_token() {
        let (db, id) = test_db().await;
        seed_ready(&db, id, &[], "S1").await;
        let fake = FakeSource::default();
        fake.states
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![], "R1", "S2")));
        fake.pages
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![], "R2", "")));
        fake.pages
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![], "R1", "")));
        let err = sync_account(&db, &fake, id)
            .await
            .expect_err("A->B->A cycle in delta must abort");
        assert!(
            err.to_string().contains("resume token did not advance"),
            "{err}"
        );
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: Some(DeltaCycle {
                    resume_token: "R2".to_string(),
                    pending_sync_token: "S2".to_string(),
                    trigger_next: false,
                }),
            }
        );
    }

    async fn test_encrypted_account() -> (Db, MasterKey, i64) {
        let db = Db::open_in_memory().await.expect("db");
        db.migrate().await.expect("migrate");
        let key = MasterKey::generate().expect("key");
        let account = db
            .upsert_google_account(
                &key,
                "a@b.c",
                &SecretText::new("master-token"),
                "android-1234",
            )
            .await
            .expect("upsert account");
        (db, key, account.id)
    }

    async fn account_status(db: &Db, id: i64) -> AccountStatus {
        db.get_account(id)
            .await
            .expect("get account")
            .expect("account exists")
            .status
    }

    #[test]
    fn status_after_sync_error_handles_all_phases_and_priors() {
        let upstream = AppError::Upstream("503".to_string());
        let crypto = AppError::Crypto("bad ciphertext");

        // NeedsRelink error always yields NeedsRelink regardless of prior or phase.
        for prior in [
            AccountStatus::Ok,
            AccountStatus::Syncing,
            AccountStatus::NeedsRelink,
        ] {
            for phase in [SyncPhase::BeforeSyncing, SyncPhase::Syncing] {
                assert_eq!(
                    status_after_sync_error(prior, phase, &AppError::NeedsRelink),
                    Some(AccountStatus::NeedsRelink)
                );
            }
        }

        // Failures before entering Syncing never mutate status.
        for prior in [
            AccountStatus::Ok,
            AccountStatus::Syncing,
            AccountStatus::NeedsRelink,
        ] {
            assert_eq!(
                status_after_sync_error(prior, SyncPhase::BeforeSyncing, &crypto),
                None
            );
            assert_eq!(
                status_after_sync_error(prior, SyncPhase::BeforeSyncing, &upstream),
                None
            );
        }

        // Failures after entering Syncing preserve NeedsRelink and restore Ok otherwise.
        assert_eq!(
            status_after_sync_error(AccountStatus::NeedsRelink, SyncPhase::Syncing, &upstream),
            Some(AccountStatus::NeedsRelink)
        );
        assert_eq!(
            status_after_sync_error(AccountStatus::Ok, SyncPhase::Syncing, &upstream),
            Some(AccountStatus::Ok)
        );
        assert_eq!(
            status_after_sync_error(AccountStatus::Syncing, SyncPhase::Syncing, &upstream),
            Some(AccountStatus::Ok)
        );
    }

    #[tokio::test]
    async fn lifecycle_transient_upstream_error_preserves_needs_relink() {
        let (db, key, id) = test_encrypted_account().await;
        db.set_account_status(id, AccountStatus::NeedsRelink)
            .await
            .expect("set needs_relink");

        let fake = FakeSource::default();
        fake.states
            .lock()
            .expect("l")
            .push_back(Err(AppError::Upstream("503".to_string())));

        let err = sync_account_lifecycle(&db, id, &key, |_creds| {
            let db = &db;
            let fake = &fake;
            async move {
                // NeedsRelink must not flicker to Syncing while sync runs.
                assert_eq!(account_status(db, id).await, AccountStatus::NeedsRelink);
                sync_account(db, fake, id).await
            }
        })
        .await
        .expect_err("upstream error must propagate");

        assert!(matches!(err, AppError::Upstream(_)), "unexpected: {err:?}");
        assert_eq!(account_status(&db, id).await, AccountStatus::NeedsRelink);
    }

    #[tokio::test]
    async fn lifecycle_crypto_error_preserves_needs_relink_without_calling_sync() {
        let (db, _key, id) = test_encrypted_account().await;
        db.set_account_status(id, AccountStatus::NeedsRelink)
            .await
            .expect("set needs_relink");
        let wrong_key = MasterKey::generate().expect("wrong key");

        let mut called = false;
        let err = sync_account_lifecycle(&db, id, &wrong_key, |_creds| {
            called = true;
            async { Ok(SyncReport::default()) }
        })
        .await
        .expect_err("wrong key must fail decryption");

        assert!(!called, "sync closure must not run when decryption fails");
        assert!(matches!(err, AppError::Crypto(_)), "unexpected: {err:?}");
        assert_eq!(account_status(&db, id).await, AccountStatus::NeedsRelink);
    }

    #[tokio::test]
    async fn lifecycle_needs_relink_error_transitions_ok_account_to_needs_relink() {
        let (db, key, id) = test_encrypted_account().await;
        let fake = FakeSource::default();
        fake.states
            .lock()
            .expect("l")
            .push_back(Err(AppError::NeedsRelink));

        let err = sync_account_lifecycle(&db, id, &key, |creds| {
            let db = &db;
            let fake = &fake;
            async move {
                assert_eq!(creds.email, "a@b.c");
                assert_eq!(creds.master_token.expose(), "master-token");
                assert_eq!(creds.android_id, "android-1234");
                assert_eq!(account_status(db, id).await, AccountStatus::Syncing);
                sync_account(db, fake, id).await
            }
        })
        .await
        .expect_err("needs_relink must propagate");

        assert!(matches!(err, AppError::NeedsRelink), "unexpected: {err:?}");
        assert_eq!(account_status(&db, id).await, AccountStatus::NeedsRelink);
    }

    #[tokio::test]
    async fn lifecycle_transient_error_restores_ok_account_from_syncing() {
        let (db, key, id) = test_encrypted_account().await;
        let fake = FakeSource::default();
        fake.states
            .lock()
            .expect("l")
            .push_back(Err(AppError::Upstream("timeout".to_string())));

        let err = sync_account_lifecycle(&db, id, &key, |_creds| {
            let db = &db;
            let fake = &fake;
            async move {
                assert_eq!(account_status(db, id).await, AccountStatus::Syncing);
                sync_account(db, fake, id).await
            }
        })
        .await
        .expect_err("upstream error must propagate");

        assert!(matches!(err, AppError::Upstream(_)), "unexpected: {err:?}");
        assert_eq!(account_status(&db, id).await, AccountStatus::Ok);
    }

    #[tokio::test]
    async fn lifecycle_success_transitions_needs_relink_account_to_ok() {
        let (db, key, id) = test_encrypted_account().await;
        db.set_account_status(id, AccountStatus::NeedsRelink)
            .await
            .expect("set needs_relink");

        let fake = FakeSource::default();
        fake.states
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K1")], "", "S1")));

        let report = sync_account_lifecycle(&db, id, &key, |_creds| {
            let db = &db;
            let fake = &fake;
            async move { sync_account(db, fake, id).await }
        })
        .await
        .expect("sync should succeed");

        assert_eq!(report.items, 1);
        assert_eq!(account_status(&db, id).await, AccountStatus::Ok);
    }

    #[tokio::test]
    async fn lifecycle_stale_syncing_status_clears_to_ok_on_transient_error() {
        let (db, key, id) = test_encrypted_account().await;
        db.set_account_status(id, AccountStatus::Syncing)
            .await
            .expect("set stale syncing");

        let fake = FakeSource::default();
        fake.states
            .lock()
            .expect("l")
            .push_back(Err(AppError::Upstream("503".to_string())));

        let err = sync_account_lifecycle(&db, id, &key, |_creds| {
            let db = &db;
            let fake = &fake;
            async move { sync_account(db, fake, id).await }
        })
        .await
        .expect_err("upstream error must propagate");

        assert!(matches!(err, AppError::Upstream(_)), "unexpected: {err:?}");
        assert_eq!(account_status(&db, id).await, AccountStatus::Ok);
    }

    #[tokio::test]
    async fn lifecycle_crypto_error_on_ok_account_leaves_status_ok() {
        let (db, _key, id) = test_encrypted_account().await;
        let wrong_key = MasterKey::generate().expect("wrong key");

        let mut called = false;
        let err = sync_account_lifecycle(&db, id, &wrong_key, |_creds| {
            called = true;
            async { Ok(SyncReport::default()) }
        })
        .await
        .expect_err("wrong key must fail decryption");

        assert!(!called);
        assert!(matches!(err, AppError::Crypto(_)), "unexpected: {err:?}");
        assert_eq!(account_status(&db, id).await, AccountStatus::Ok);
    }

    #[tokio::test]
    async fn cancel_between_init_pages_commits_cleanly_and_resumes_next_run() {
        let (db, id) = test_db().await;
        let cancel = CancellationToken::new();

        struct CancelAfterState {
            cancel: CancellationToken,
        }
        #[async_trait]
        impl LibrarySource for CancelAfterState {
            async fn state(
                &self,
                _sync_token: &str,
                _cancel: &CancellationToken,
            ) -> AppResult<LibraryPage> {
                self.cancel.cancel();
                Ok(page(vec![item("K1")], "R1", "S1"))
            }
            async fn page_init(
                &self,
                _resume_token: &str,
                _cancel: &CancellationToken,
            ) -> AppResult<LibraryPage> {
                Err(AppError::Internal(
                    "page_init must not run after cancellation".to_string(),
                ))
            }
            async fn page(
                &self,
                _resume_token: &str,
                _sync_token: &str,
                _cancel: &CancellationToken,
            ) -> AppResult<LibraryPage> {
                Err(AppError::Internal(
                    "page must not run during init".to_string(),
                ))
            }
        }

        let source1 = CancelAfterState {
            cancel: cancel.clone(),
        };
        let report1 = sync_account_with_cancel(&db, &source1, id, &cancel)
            .await
            .expect("cancelled sync returns Ok with committed progress");
        assert_eq!(report1.pages, 1);
        assert_eq!(report1.items, 1);
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Initializing {
                resume_token: "R1".to_string(),
                pending_sync_token: Some("S1".to_string()),
            }
        );

        // Second run with an uncancelled token resumes from R1 to Ready.
        let fake = FakeSource::default();
        fake.inits
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K2")], "", "")));
        let report2 = sync_account(&db, &fake, id).await.expect("resume");
        assert_eq!(report2.pages, 1);
        assert_eq!(report2.items, 1);
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            }
        );
    }

    #[tokio::test]
    async fn sync_report_aggregates_items_skipped_across_pages() {
        let (db, id) = test_db().await;
        let fake = FakeSource::default();
        let mut p1 = page(vec![item("K1")], "R1", "S1");
        p1.items_skipped = 2;
        let mut p2 = page(vec![item("K2")], "", "");
        p2.items_skipped = 1;
        fake.states.lock().expect("l").push_back(Ok(p1));
        fake.inits.lock().expect("l").push_back(Ok(p2));

        let report = sync_account(&db, &fake, id).await.expect("sync");
        assert_eq!(report.pages, 2);
        assert_eq!(report.items, 2);
        assert_eq!(report.items_skipped, 3);
    }

    #[tokio::test]
    async fn malformed_deletion_fails_page_without_advancing_sync_token() {
        use crate::providers::google::parse::parse_library_page;
        use crate::providers::google::wire::{Wire, encode_fields};

        let (db, id) = test_db().await;
        seed_ready(&db, id, &[item("TO_DELETE")], "S1").await;

        // Build a raw library page carrying sync token S2 and a malformed deletion entry.
        let bad_deletion = encode_fields(&vec![(
            1,
            Wire::Len(encode_fields(&vec![
                (1, Wire::Varint(1)),
                (2, Wire::Len(b"hello".to_vec())),
            ])),
        )]);
        let inner = encode_fields(&vec![
            (6, Wire::Len(b"S2".to_vec())),
            (9, Wire::Len(bad_deletion)),
        ]);
        let raw_page = encode_fields(&vec![(1, Wire::Len(inner))]);
        let parsed_err = parse_library_page(&raw_page).map_err(AppError::from);

        let fake = FakeSource::default();
        fake.states.lock().expect("l").push_back(parsed_err);
        let err = sync_account(&db, &fake, id)
            .await
            .expect_err("malformed deletion must fail sync");
        assert!(
            err.to_string().contains("malformed deletion"),
            "unexpected error: {err}"
        );

        // Sync token must remain at S1 and the failure must be surfaced in last_error.
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            }
        );
        let last_error: Option<String> =
            sqlx::query_scalar("SELECT last_error FROM sync_state WHERE account_id = ?")
                .bind(id)
                .fetch_one(db.pool())
                .await
                .expect("last_error");
        assert!(
            last_error
                .as_deref()
                .is_some_and(|m| m.contains("malformed deletion")),
            "expected last_error to record deletion parse failure, got {last_error:?}"
        );
    }

    #[tokio::test]
    async fn concurrent_sync_conflict_aborts_without_clobbering_winner_or_inserting_ghosts() {
        let (db, key, id) = test_encrypted_account().await;
        seed_ready(&db, id, &[item("ALIVE")], "S1").await;

        struct RacingSource {
            db: Db,
            account_id: i64,
        }
        #[async_trait]
        impl LibrarySource for RacingSource {
            async fn state(
                &self,
                _sync: &str,
                _cancel: &CancellationToken,
            ) -> AppResult<LibraryPage> {
                // Simulate another process (e.g. CLI vs serve) advancing S1 -> S2
                // and deleting ALIVE while this sync's RPC was in flight.
                let cur = self.db.load_sync_cursor(self.account_id).await?;
                self.db
                    .apply_sync_page(
                        self.account_id,
                        &cur,
                        &[item("FRESH")],
                        &["ALIVE".to_string()],
                        &SyncState::Ready {
                            sync_token: "S2".to_string(),
                            cycle: None,
                        },
                        SyncGenerationOp::Preserve,
                        &[],
                        &[],
                    )
                    .await?;
                // Return our stale view that still carries GHOST and S_STALE.
                Ok(page(vec![item("GHOST")], "", "S_STALE"))
            }
            async fn page_init(
                &self,
                _resume: &str,
                _cancel: &CancellationToken,
            ) -> AppResult<LibraryPage> {
                Err(AppError::Internal("unexpected page_init".to_string()))
            }
            async fn page(
                &self,
                _resume: &str,
                _sync: &str,
                _cancel: &CancellationToken,
            ) -> AppResult<LibraryPage> {
                Err(AppError::Internal("unexpected page".to_string()))
            }
        }

        let source = RacingSource {
            db: db.clone(),
            account_id: id,
        };
        let err = sync_account_lifecycle(&db, id, &key, |_creds| {
            let db = &db;
            let source = &source;
            async move { sync_account(db, source, id).await }
        })
        .await
        .expect_err("stale concurrent writer must fail with SyncConflict");
        assert!(matches!(err, AppError::SyncConflict), "unexpected: {err:?}");

        // Winner's token S2, items (FRESH only, no GHOST), and NULL last_error
        // must remain completely intact.
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S2".to_string(),
                cycle: None,
            }
        );
        let keys: Vec<String> = sqlx::query_scalar(
            "SELECT provider_key FROM media_items WHERE account_id = ? ORDER BY provider_key",
        )
        .bind(id)
        .fetch_all(db.pool())
        .await
        .expect("keys");
        assert_eq!(keys, vec!["FRESH".to_string()]);
        let last_error: Option<String> =
            sqlx::query_scalar("SELECT last_error FROM sync_state WHERE account_id = ?")
                .bind(id)
                .fetch_one(db.pool())
                .await
                .expect("last_error");
        assert_eq!(last_error, None);
    }

    #[tokio::test]
    async fn stale_sync_needs_relink_does_not_overwrite_fresh_relink() {
        let (db, key, id) = test_encrypted_account().await;

        let err = sync_account_lifecycle(&db, id, &key, |_creds| {
            let db = &db;
            let key = &key;
            async move {
                // While this generation-1 sync is in flight, user relinks the
                // account (generation 2, status reset to ok).
                let relinked = db
                    .upsert_google_account(
                        key,
                        "a@b.c",
                        &SecretText::new("master-fresh"),
                        "android-fresh",
                    )
                    .await
                    .expect("relink");
                assert_eq!(relinked.id, id);
                assert_eq!(relinked.secret_generation, 2);
                assert_eq!(relinked.status, AccountStatus::Ok);

                // The old generation-1 credential then fails with NeedsRelink.
                Err(AppError::NeedsRelink)
            }
        })
        .await
        .expect_err("stale sync propagates NeedsRelink");
        assert!(matches!(err, AppError::NeedsRelink), "unexpected: {err:?}");

        // Freshly relinked generation-2 account must stay Ok, NOT NeedsRelink.
        assert_eq!(account_status(&db, id).await, AccountStatus::Ok);
    }

    #[tokio::test]
    async fn cancel_mid_delta_cycle_commits_progress_and_resumes_next_run() {
        let (db, id) = test_db().await;
        seed_ready(&db, id, &[item("OLD")], "S1").await;
        let cancel = CancellationToken::new();

        struct CancelAfterDeltaState {
            cancel: CancellationToken,
        }
        #[async_trait]
        impl LibrarySource for CancelAfterDeltaState {
            async fn state(
                &self,
                sync_token: &str,
                _cancel: &CancellationToken,
            ) -> AppResult<LibraryPage> {
                assert_eq!(sync_token, "S1");
                self.cancel.cancel();
                Ok(page(vec![item("K1")], "R1", "S2"))
            }
            async fn page_init(
                &self,
                _resume_token: &str,
                _cancel: &CancellationToken,
            ) -> AppResult<LibraryPage> {
                Err(AppError::Internal("unexpected page_init".to_string()))
            }
            async fn page(
                &self,
                _resume_token: &str,
                _sync_token: &str,
                _cancel: &CancellationToken,
            ) -> AppResult<LibraryPage> {
                Err(AppError::Internal(
                    "page must not run after cancellation".to_string(),
                ))
            }
        }

        let source1 = CancelAfterDeltaState {
            cancel: cancel.clone(),
        };
        let report1 = sync_account_with_cancel(&db, &source1, id, &cancel)
            .await
            .expect("cancelled delta returns Ok with committed progress");
        assert_eq!(report1.pages, 1);
        assert_eq!(report1.items, 1);
        assert_eq!(report1.state, "paused (shutdown)");
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: Some(DeltaCycle {
                    resume_token: "R1".to_string(),
                    pending_sync_token: "S2".to_string(),
                    trigger_next: false,
                }),
            }
        );

        // Next run resumes directly from page(R1, S1) without calling state().
        let fake2 = FakeSource::default();
        fake2
            .pages
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K2")], "", "")));
        let report2 = sync_account(&db, &fake2, id).await.expect("resume delta");
        assert_eq!(report2.pages, 1);
        assert_eq!(report2.items, 1);
        assert!(fake2.state_calls.lock().expect("l").is_empty());
        assert_eq!(
            *fake2.page_calls.lock().expect("l"),
            vec![("R1".to_string(), "S1".to_string())]
        );
        assert_eq!(item_keys(&db, id).await, vec!["K1", "K2", "OLD"]);
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S2".to_string(),
                cycle: None,
            }
        );
    }

    #[tokio::test]
    async fn delta_cycle_exceeding_page_budget_resumes_and_completes_on_next_run() {
        let (db, id) = test_db().await;
        seed_ready(&db, id, &[item("OLD")], "S1").await;

        // Script a single 1,003-page delta cycle (exceeding MAX_PAGES_PER_RUN = 1,000).
        let total_pages = MAX_PAGES_PER_RUN + 3;
        let fake = FakeSource::default();
        fake.states
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("FIRST")], "R1", "S2")));
        {
            let mut pages = fake.pages.lock().expect("l");
            for idx in 1..total_pages {
                let is_last = idx + 1 == total_pages;
                let next_resume = if is_last {
                    String::new()
                } else {
                    format!("R{}", idx + 1)
                };
                let mut p = if is_last {
                    page(vec![item("LAST")], &next_resume, "")
                } else {
                    page(vec![], &next_resume, "")
                };
                if is_last {
                    p.deletions = vec!["OLD".to_string()];
                }
                pages.push_back(Ok(p));
            }
        }

        // Run 1 commits 1,000 pages and aborts at the page budget with R1000 persisted.
        let err = sync_account(&db, &fake, id)
            .await
            .expect_err("first run must stop at page budget");
        assert!(
            err.to_string().contains("exceeded 1000 pages"),
            "unexpected error: {err}"
        );
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: Some(DeltaCycle {
                    resume_token: format!("R{MAX_PAGES_PER_RUN}"),
                    pending_sync_token: "S2".to_string(),
                    trigger_next: false,
                }),
            }
        );
        assert_eq!(fake.state_calls.lock().expect("l").len(), 1);
        assert_eq!(
            fake.page_calls.lock().expect("l").len(),
            MAX_PAGES_PER_RUN - 1
        );

        // Run 2 resumes directly at R1000 (no state() replay) and completes the final 3 pages.
        let report2 = sync_account(&db, &fake, id)
            .await
            .expect("second run must finish remaining delta pages");
        assert_eq!(report2.pages, 3);
        assert_eq!(report2.items, 1);
        assert_eq!(report2.deletions, 1);
        assert_eq!(fake.state_calls.lock().expect("l").len(), 1);
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S2".to_string(),
                cycle: None,
            }
        );
        assert_eq!(item_keys(&db, id).await, vec!["FIRST", "LAST"]);
    }

    #[tokio::test]
    async fn interrupted_delta_cycle_preserves_trigger_next_and_runs_following_cycle() {
        let (db, id) = test_db().await;
        seed_ready(&db, id, &[], "S1").await;

        // Run 1: cycle 1 starts with trigger_next = true, then fails on page 2.
        let fake1 = FakeSource::default();
        let mut c1p1 = page(vec![item("C1_P1")], "R1", "S2");
        c1p1.trigger_next = true;
        fake1.states.lock().expect("l").push_back(Ok(c1p1));
        fake1
            .pages
            .lock()
            .expect("l")
            .push_back(Err(AppError::Upstream("503".to_string())));
        assert!(sync_account(&db, &fake1, id).await.is_err());
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: Some(DeltaCycle {
                    resume_token: "R1".to_string(),
                    pending_sync_token: "S2".to_string(),
                    trigger_next: true,
                }),
            }
        );

        // Run 2: finishes cycle 1 via page(R1, S1), then immediately executes cycle 2 state(S2).
        let fake2 = FakeSource::default();
        fake2
            .pages
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("C1_P2")], "", "")));
        fake2
            .states
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("C2_P1")], "", "S3")));

        let report = sync_account(&db, &fake2, id)
            .await
            .expect("resumed trigger_next cycle must run cycle 2");
        assert_eq!(report.pages, 2);
        assert_eq!(
            *fake2.page_calls.lock().expect("l"),
            vec![("R1".to_string(), "S1".to_string())]
        );
        assert_eq!(*fake2.state_calls.lock().expect("l"), vec!["S2"]);
        assert_eq!(item_keys(&db, id).await, vec!["C1_P1", "C1_P2", "C2_P1"]);
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S3".to_string(),
                cycle: None,
            }
        );
    }

    #[tokio::test]
    async fn interrupted_delta_cycle_with_unchanged_token_and_trigger_next_still_aborts() {
        let (db, id) = test_db().await;
        seed_ready(&db, id, &[], "S1").await;

        let fake1 = FakeSource::default();
        let mut p1 = page(vec![item("K1")], "R1", "S1");
        p1.trigger_next = true;
        fake1.states.lock().expect("l").push_back(Ok(p1));
        fake1
            .pages
            .lock()
            .expect("l")
            .push_back(Err(AppError::Upstream("503".to_string())));
        assert!(sync_account(&db, &fake1, id).await.is_err());

        let fake2 = FakeSource::default();
        fake2
            .pages
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K2")], "", "")));
        let err = sync_account(&db, &fake2, id)
            .await
            .expect_err("unchanged sync token with trigger_next must still abort after resume");
        assert!(err.to_string().contains("sync token unchanged"), "{err}");
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            }
        );
    }

    #[tokio::test]
    async fn needs_resync_sweeps_upstream_deletions_across_multi_page_crash_resume() {
        let (db, id) = test_db().await;
        let other_id = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'other@b.c', 0)",
        )
        .execute(db.pool())
        .await
        .expect("other account")
        .last_insert_rowid();
        seed_ready(&db, other_id, &[item("OTHER_ACCOUNT_PHOTO")], "S_OTHER").await;

        // Initial full sync populates K_KEEP_P1, K_KEEP_P2, K_DEL_INIT.
        let init_fake = FakeSource::default();
        init_fake.states.lock().expect("l").push_back(Ok(page(
            vec![item("K_KEEP_P1"), item("K_KEEP_P2"), item("K_DEL_INIT")],
            "",
            "S1",
        )));
        sync_account(&db, &init_fake, id)
            .await
            .expect("initial sync");

        // Follow-up delta adds K_DEL_DELTA (which will also be deleted before resync).
        let delta_fake = FakeSource::default();
        delta_fake.states.lock().expect("l").push_back(Ok(page(
            vec![item("K_DEL_DELTA")],
            "",
            "S2",
        )));
        sync_account(&db, &delta_fake, id)
            .await
            .expect("delta sync");
        assert_eq!(
            item_keys(&db, id).await,
            vec!["K_DEL_DELTA", "K_DEL_INIT", "K_KEEP_P1", "K_KEEP_P2"]
        );

        // Force account into NeedsResync (e.g. invalidated sync token).
        let cur = db.load_sync_cursor(id).await.expect("cursor");
        db.apply_sync_page(
            id,
            &cur,
            &[],
            &[],
            &SyncState::NeedsResync,
            SyncGenerationOp::Preserve,
            &[],
            &[],
        )
        .await
        .expect("mark needs_resync");

        // Resync run 1: page 1 returns K_KEEP_P1 + K_NEW, then page 2 fails mid-init.
        let resync1 = FakeSource::default();
        resync1.states.lock().expect("l").push_back(Ok(page(
            vec![item("K_KEEP_P1"), item("K_NEW")],
            "R1",
            "S3",
        )));
        resync1
            .inits
            .lock()
            .expect("l")
            .push_back(Err(AppError::Upstream("503".to_string())));
        assert!(sync_account(&db, &resync1, id).await.is_err());

        // Mid-resync: nothing has been swept yet (K_KEEP_P2 and deleted rows still present).
        assert_eq!(
            item_keys(&db, id).await,
            vec![
                "K_DEL_DELTA",
                "K_DEL_INIT",
                "K_KEEP_P1",
                "K_KEEP_P2",
                "K_NEW",
            ]
        );
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Initializing {
                resume_token: "R1".to_string(),
                pending_sync_token: Some("S3".to_string()),
            }
        );

        // Resync run 2: resumes from R1 (same sync_generation!), returns K_KEEP_P2, completes.
        let resync2 = FakeSource::default();
        resync2
            .inits
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![item("K_KEEP_P2")], "", "")));
        let report = sync_account(&db, &resync2, id)
            .await
            .expect("resumed resync must complete");
        assert_eq!(report.pages, 1);
        assert_eq!(report.items, 1);
        assert_eq!(report.deletions, 2);
        assert!(resync2.state_calls.lock().expect("l").is_empty());

        // Stale items from both init (K_DEL_INIT) and delta (K_DEL_DELTA) are swept;
        // items from pre-crash page 1 (K_KEEP_P1, K_NEW) and page 2 (K_KEEP_P2) survive.
        assert_eq!(
            item_keys(&db, id).await,
            vec!["K_KEEP_P1", "K_KEEP_P2", "K_NEW"]
        );
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S3".to_string(),
                cycle: None,
            }
        );
        // Other account's items must remain completely untouched.
        assert_eq!(item_keys(&db, other_id).await, vec!["OTHER_ACCOUNT_PHOTO"]);
    }

    #[tokio::test]
    async fn needs_resync_empty_listing_sweeps_all_stale_items() {
        let (db, id) = test_db().await;
        seed_ready(&db, id, &[item("K1"), item("K2")], "S1").await;
        let cur = db.load_sync_cursor(id).await.expect("cursor");
        db.apply_sync_page(
            id,
            &cur,
            &[],
            &[],
            &SyncState::NeedsResync,
            SyncGenerationOp::Preserve,
            &[],
            &[],
        )
        .await
        .expect("mark needs_resync");

        let fake = FakeSource::default();
        fake.states
            .lock()
            .expect("l")
            .push_back(Ok(page(vec![], "", "S2")));
        let report = sync_account(&db, &fake, id).await.expect("empty resync");
        assert_eq!(report.pages, 1);
        assert_eq!(report.items, 0);
        assert_eq!(report.deletions, 2);
        assert!(item_keys(&db, id).await.is_empty());
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S2".to_string(),
                cycle: None,
            }
        );
    }

    #[tokio::test]
    async fn sync_account_with_cancel_treats_in_flight_cancelled_rpc_as_clean_pause() {
        let (db, id) = test_db().await;
        let cancel = CancellationToken::new();

        struct CancelDuringPageInit;
        #[async_trait]
        impl LibrarySource for CancelDuringPageInit {
            async fn state(
                &self,
                _sync_token: &str,
                _cancel: &CancellationToken,
            ) -> AppResult<LibraryPage> {
                Ok(page(vec![item("K1")], "R1", "S1"))
            }
            async fn page_init(
                &self,
                _resume_token: &str,
                cancel: &CancellationToken,
            ) -> AppResult<LibraryPage> {
                cancel.cancel();
                Err(AppError::Cancelled)
            }
            async fn page(
                &self,
                _resume_token: &str,
                _sync_token: &str,
                _cancel: &CancellationToken,
            ) -> AppResult<LibraryPage> {
                Err(AppError::Internal("unexpected page".to_string()))
            }
        }

        let report = sync_account_with_cancel(&db, &CancelDuringPageInit, id, &cancel)
            .await
            .expect("in-flight Cancelled RPC must return clean pause Ok");
        assert_eq!(report.pages, 1);
        assert_eq!(report.items, 1);
        assert_eq!(report.state, "paused (shutdown)");
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Initializing {
                resume_token: "R1".to_string(),
                pending_sync_token: Some("S1".to_string()),
            }
        );
        let last_error: Option<String> =
            sqlx::query_scalar("SELECT last_error FROM sync_state WHERE account_id = ?")
                .bind(id)
                .fetch_one(db.pool())
                .await
                .expect("last_error");
        assert_eq!(
            last_error, None,
            "clean shutdown cancellation must not record a sync error"
        );
    }

    #[tokio::test]
    async fn stale_token_rejection_transitions_ready_and_initializing_to_needs_resync_and_recovers()
    {
        use crate::providers::google::parse::CollectionItem;

        let (db, id) = test_db().await;
        // Seed Ready state with one photo and two albums (one will be swept on resync).
        let init_cur = db.load_sync_cursor(id).await.expect("cursor");
        db.apply_sync_page(
            id,
            &init_cur,
            &[item("KEEP"), item("STALE")],
            &[],
            &SyncState::Ready {
                sync_token: "S_STALE".to_string(),
                cycle: None,
            },
            SyncGenerationOp::StampAndSweep { generation: 1 },
            &[
                CollectionItem {
                    collection_key: "ALB_KEEP".to_string(),
                    title: Some("Keep".to_string()),
                    item_count: 1,
                    collection_type: 1,
                },
                CollectionItem {
                    collection_key: "ALB_STALE".to_string(),
                    title: Some("Stale".to_string()),
                    item_count: 1,
                    collection_type: 1,
                },
            ],
            &[],
        )
        .await
        .expect("seed ready");

        // 1. Delta sync encounters SyncTokenRejected -> transitions Ready -> NeedsResync.
        let rejected = FakeSource::default();
        rejected
            .states
            .lock()
            .expect("l")
            .push_back(Err(AppError::SyncTokenRejected(
                "HTTP 400 stale sync token".to_string(),
            )));
        let err = sync_account(&db, &rejected, id)
            .await
            .expect_err("must return SyncTokenRejected");
        assert!(matches!(err, AppError::SyncTokenRejected(_)), "{err:?}");
        let cursor = db.load_sync_cursor(id).await.expect("cursor");
        assert_eq!(cursor.state, SyncState::NeedsResync);
        assert_eq!(cursor.sync_generation, 1);

        // 2. Next sync starts fresh init (empty sync token), sweeps STALE item and ALB_STALE album.
        let recovery = FakeSource::default();
        let mut recovery_page = page(vec![item("KEEP")], "", "S_FRESH");
        recovery_page.collections.push(CollectionItem {
            collection_key: "ALB_KEEP".to_string(),
            title: Some("Keep".to_string()),
            item_count: 1,
            collection_type: 1,
        });
        recovery
            .states
            .lock()
            .expect("l")
            .push_back(Ok(recovery_page));
        let report = sync_account(&db, &recovery, id)
            .await
            .expect("resync recovery must succeed");
        assert_eq!(
            recovery.state_calls.lock().expect("l").as_slice(),
            &[String::new()]
        );
        assert_eq!(report.collections, 1);
        assert_eq!(report.swept_albums, 1);
        assert_eq!(report.deletions, 1);
        let album_keys: Vec<String> = sqlx::query_scalar(
            "SELECT provider_key FROM albums WHERE account_id = ? ORDER BY provider_key",
        )
        .bind(id)
        .fetch_all(db.pool())
        .await
        .expect("albums");
        assert_eq!(album_keys, vec!["ALB_KEEP".to_string()]);

        // 3. Initializing state encountering SyncTokenRejected also transitions to NeedsResync.
        let ready_cur = db.load_sync_cursor(id).await.expect("cur");
        db.apply_sync_page(
            id,
            &ready_cur,
            &[],
            &[],
            &SyncState::Initializing {
                resume_token: "R_STALE".to_string(),
                pending_sync_token: Some("S_PEND".to_string()),
            },
            SyncGenerationOp::Stamp { generation: 3 },
            &[],
            &[],
        )
        .await
        .expect("seed initializing");

        let init_rejected = FakeSource::default();
        init_rejected
            .inits
            .lock()
            .expect("l")
            .push_back(Err(AppError::SyncTokenRejected(
                "HTTP 410 expired resume token".to_string(),
            )));
        let err = sync_account(&db, &init_rejected, id)
            .await
            .expect_err("must return SyncTokenRejected");
        assert!(matches!(err, AppError::SyncTokenRejected(_)), "{err:?}");
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::NeedsResync
        );
    }

    #[tokio::test]
    async fn delta_collection_deletion_removes_album_and_reports_count() {
        use crate::providers::google::parse::CollectionItem;

        let (db, id) = test_db().await;
        let init_cur = db.load_sync_cursor(id).await.expect("cursor");
        db.apply_sync_page(
            id,
            &init_cur,
            &[item("K1")],
            &[],
            &SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            },
            SyncGenerationOp::StampAndSweep { generation: 1 },
            &[
                CollectionItem {
                    collection_key: "ALB_KEEP".to_string(),
                    title: Some("Keep".to_string()),
                    item_count: 1,
                    collection_type: 1,
                },
                CollectionItem {
                    collection_key: "ALB_DEL".to_string(),
                    title: Some("Deleted".to_string()),
                    item_count: 0,
                    collection_type: 1,
                },
            ],
            &[],
        )
        .await
        .expect("seed");

        let delta = FakeSource::default();
        let mut p = page(vec![], "", "S2");
        p.collection_deletions = vec!["ALB_DEL".to_string()];
        delta.states.lock().expect("l").push_back(Ok(p));

        let report = sync_account(&db, &delta, id).await.expect("delta");
        assert_eq!(report.collection_deletions, 1);
        assert_eq!(report.swept_albums, 0);

        let album_keys: Vec<String> = sqlx::query_scalar(
            "SELECT provider_key FROM albums WHERE account_id = ? ORDER BY provider_key",
        )
        .bind(id)
        .fetch_all(db.pool())
        .await
        .expect("albums");
        assert_eq!(album_keys, vec!["ALB_KEEP".to_string()]);
    }
}
