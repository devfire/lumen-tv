//! Amazon Photos library sync engine and generation-guarded account lifecycle.
//!
//! Amazon `/drive/v1/search` is offset-paginated without a delta cursor, so
//! each sync stamps all seen items with a monotonic `sync_generation` via
//! [`Db::apply_sync_page`]. Crashes or cancellations mid-run persist the next
//! offset in `SyncState::Initializing { resume_token }` and resume from there.
//!
//! The final page sweeps deleted items only if the run started at offset 0 and
//! the listing held still while it was paged. Each page after the first asks
//! again for the previous page's last item, so that a shift is noticed.

use std::time::Duration;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::cache::purge_cache_files;
use crate::crypto::MasterKey;
use crate::db::Db;
use crate::db::accounts::AccountStatus;
use crate::db::sync::{PurgedCacheFile, SyncGenerationOp, SyncState};
use crate::error::{AppError, AppResult};
use crate::providers::ProviderKind;
use crate::providers::google::sync::{CachePurgeTarget, SyncReport};

use super::api::AmazonApi;
use super::auth::AmazonCookies;
use super::parse::AmazonSearchPage;

/// Items requested per `/drive/v1/search` page.
pub const PAGE_LIMIT: u64 = 200;
/// Maximum pages fetched in a single sync run (200 * 1,000 = 200,000 items).
pub const MAX_PAGES_PER_RUN: usize = 1_000;
/// Polite delay between consecutive `/drive/v1/search` pages so large library
/// syncs stay below Amazon Photos' per-minute rate limit.
pub const DEFAULT_PAGE_DELAY: Duration = Duration::from_millis(500);

/// Source port for Amazon library paging. Implemented by [`AmazonLibrary`] in
/// production and scripted fakes in unit tests.
#[async_trait]
pub trait AmazonLibrarySource: Send + Sync {
    async fn search_page(
        &self,
        offset: u64,
        limit: u64,
        cancel: &CancellationToken,
    ) -> AppResult<AmazonSearchPage>;

    /// Delay to wait between consecutive pages (defaults to zero for fakes).
    fn page_delay(&self) -> Duration {
        Duration::ZERO
    }
}

/// Production [`AmazonLibrarySource`] backed by [`AmazonApi`] and one
/// account's decrypted [`AmazonCookies`].
pub struct AmazonLibrary<'a> {
    api: &'a AmazonApi,
    cookies: &'a AmazonCookies,
    page_delay: Duration,
}

impl<'a> AmazonLibrary<'a> {
    pub fn new(api: &'a AmazonApi, cookies: &'a AmazonCookies) -> Self {
        Self {
            api,
            cookies,
            page_delay: DEFAULT_PAGE_DELAY,
        }
    }
}

#[async_trait]
impl AmazonLibrarySource for AmazonLibrary<'_> {
    async fn search_page(
        &self,
        offset: u64,
        limit: u64,
        cancel: &CancellationToken,
    ) -> AppResult<AmazonSearchPage> {
        self.api
            .search_photos(self.cookies, offset, limit, cancel)
            .await
    }

    fn page_delay(&self) -> Duration {
        self.page_delay
    }
}

async fn purge_files(target: Option<&CachePurgeTarget>, files: &[PurgedCacheFile]) {
    if files.is_empty() {
        return;
    }
    let Some(target) = target else {
        return;
    };
    match target {
        CachePurgeTarget::Live(cache) => {
            let _ = cache.purge_files(files).await;
        }
        CachePurgeTarget::Dir(dir) => {
            let _ = purge_cache_files(dir, files).await;
        }
    }
}

fn next_generation(current: i64) -> AppResult<i64> {
    current
        .checked_add(1)
        .ok_or_else(|| AppError::Internal("sync_generation overflow".to_string()))
}

/// One run's progress through the offset-paginated listing, and whether it
/// proves that a row the run did not see is gone upstream.
struct ListingWalk {
    /// Number of listing positions covered so far.
    offset: u64,
    /// `total_count` reported by this run's first page.
    total_count: Option<u64>,
    /// Last item of the previous page, expected at the start of the next one.
    anchor: Option<String>,
    /// Cleared once the run can no longer claim it saw the whole listing.
    complete: bool,
}

struct Advance {
    is_final: bool,
    /// The page started with the anchor, which the previous page already held.
    repeated: bool,
}

impl ListingWalk {
    fn new(offset: u64) -> Self {
        Self {
            offset,
            total_count: None,
            anchor: None,
            complete: offset == 0,
        }
    }

    fn request_offset(&self) -> u64 {
        self.offset.saturating_sub(u64::from(self.anchor.is_some()))
    }

    /// Account for the page fetched at [`Self::request_offset`]. `None` means
    /// the listing stopped yielding new items short of `total_count`.
    fn advance(&mut self, page: &AmazonSearchPage) -> Option<Advance> {
        let raw_count = u64::try_from(page.raw_count).unwrap_or(u64::MAX);
        let end = self.request_offset().saturating_add(raw_count);
        let is_final = end >= page.total_count;
        if !is_final && end <= self.offset {
            return None;
        }
        let first = page.items.first().map(|item| &item.media_key);
        let repeated = self.anchor.is_some() && first == self.anchor.as_ref();
        let shifted = self.anchor.is_some() && !repeated;
        let resized = *self.total_count.get_or_insert(page.total_count) != page.total_count;
        self.anchor = page.items.last().map(|item| item.media_key.clone());
        // Without an anchor the next page cannot be checked against this one.
        let unanchored = !is_final && self.anchor.is_none();
        if shifted || resized || unanchored {
            self.complete = false;
        }
        self.offset = end;
        Some(Advance { is_final, repeated })
    }
}

/// Drive one Amazon Photos sync run, committing every page transactionally and
/// honouring `cancel` at page boundaries.
pub async fn sync_amazon_account(
    db: &Db,
    source: &dyn AmazonLibrarySource,
    account_id: i64,
    cancel: &CancellationToken,
    cache_purge: Option<CachePurgeTarget>,
) -> AppResult<SyncReport> {
    let mut cursor = db.load_sync_cursor(account_id).await?;
    let (offset, generation) = match &cursor.state {
        SyncState::Initializing { resume_token, .. } => match resume_token.parse::<u64>() {
            Ok(off) => (off, cursor.sync_generation.max(1)),
            Err(_) => (0, next_generation(cursor.sync_generation)?),
        },
        SyncState::Uninitialized | SyncState::NeedsResync | SyncState::Ready { .. } => {
            (0, next_generation(cursor.sync_generation)?)
        }
    };

    let mut walk = ListingWalk::new(offset);
    let mut report = SyncReport::default();
    let run_res: AppResult<()> = async {
        loop {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if report.pages >= MAX_PAGES_PER_RUN {
                report.state = "initializing".to_string();
                return Ok(());
            }

            let page = source
                .search_page(walk.request_offset(), PAGE_LIMIT, cancel)
                .await?;
            let Some(step) = walk.advance(&page) else {
                // Resuming would ask for the same gap forever; start over instead.
                if matches!(cursor.state, SyncState::Initializing { .. }) {
                    db.mark_needs_resync_if_cursor(account_id, &cursor, None)
                        .await?;
                }
                return Err(AppError::Upstream(format!(
                    "Amazon search returned no further items at offset {} of {}",
                    walk.offset, page.total_count
                )));
            };

            let (next_state, gen_op) = if step.is_final {
                let gen_op = if walk.complete {
                    SyncGenerationOp::StampAndSweep { generation }
                } else {
                    tracing::warn!(
                        account_id,
                        "Amazon run was resumed or the listing changed; deferring deletions to the next sync"
                    );
                    SyncGenerationOp::Stamp { generation }
                };
                (
                    SyncState::Ready {
                        sync_token: format!("amazon-gen-{generation}"),
                        cycle: None,
                    },
                    gen_op,
                )
            } else {
                (
                    SyncState::Initializing {
                        resume_token: walk.offset.to_string(),
                        pending_sync_token: None,
                    },
                    SyncGenerationOp::Stamp { generation },
                )
            };

            let commit = db
                .apply_sync_page(
                    account_id,
                    &cursor,
                    &page.items,
                    &[],
                    &next_state,
                    gen_op,
                    &[],
                    &[],
                )
                .await?;
            purge_files(cache_purge.as_ref(), &commit.purged_cache_files).await;

            cursor = commit.cursor;
            report.pages += 1;
            report.items += page.items.len() - usize::from(step.repeated);
            report.items_skipped += page.items_skipped;
            report.deletions += usize::try_from(commit.swept_items).unwrap_or(usize::MAX);
            report.swept_albums += usize::try_from(commit.swept_albums).unwrap_or(usize::MAX);
            if commit.swept_items > 0 {
                tracing::info!(
                    account_id,
                    swept_items = commit.swept_items,
                    "swept stale media items absent from Amazon listing"
                );
            }

            if step.is_final {
                report.state = "ready".to_string();
                return Ok(());
            }

            let delay = source.page_delay();
            if !delay.is_zero() {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(AppError::Cancelled),
                    () = tokio::time::sleep(delay) => {}
                }
            }
        }
    }
    .await;

    match run_res {
        Ok(()) => Ok(report),
        Err(err) => {
            if !matches!(err, AppError::SyncConflict)
                && let Err(db_err) = db.set_sync_error(account_id, &err.to_string()).await
            {
                tracing::warn!(
                    account_id,
                    sync_error = %err,
                    db_error = %db_err,
                    "failed to persist Amazon sync last_error"
                );
            }
            Err(err)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncPhase {
    BeforeSyncing,
    Syncing,
}

fn status_after_error(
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

/// Run an Amazon account's sync lifecycle: load/decrypt cookies, manage
/// generation-guarded `accounts.status` transitions, and execute `run_sync`.
pub async fn sync_amazon_lifecycle<F, Fut>(
    db: &Db,
    account_id: i64,
    key: &MasterKey,
    run_sync: F,
) -> AppResult<SyncReport>
where
    F: FnOnce(AmazonCookies) -> Fut,
    Fut: std::future::Future<Output = AppResult<SyncReport>>,
{
    let account = db
        .get_account(account_id)
        .await?
        .ok_or(AppError::NotFound)?;
    if account.provider != ProviderKind::Amazon {
        return Err(AppError::Internal(format!(
            "account {account_id} is provider {}, expected amazon",
            account.provider.as_str()
        )));
    }
    let prior_status = account.status;
    let secret_generation = account.secret_generation;
    let mut phase = SyncPhase::BeforeSyncing;

    let result: AppResult<SyncReport> = async {
        let secret = account.master_token(key)?;
        let cookies = AmazonCookies::from_storage_secret(&secret)?;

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

        run_sync(cookies).await
    }
    .await;

    match result {
        Ok(report) => {
            let _ = db
                .set_account_status_if_generation(account.id, secret_generation, AccountStatus::Ok)
                .await?;
            Ok(report)
        }
        Err(err) => {
            if let Some(next_status) = status_after_error(prior_status, phase, &err) {
                let _ = db
                    .set_account_status_if_generation(account.id, secret_generation, next_status)
                    .await?;
            }
            Err(err)
        }
    }
}
