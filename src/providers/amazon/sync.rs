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

use crate::crypto::MasterKey;
use crate::db::Db;
use crate::db::sync::{SyncGenerationOp, SyncState};
use crate::model::LibraryPage;
use crate::model::ProviderKind;
use crate::providers::error::{SyncError, SyncResult};
use crate::providers::model::{CachePurgeTarget, SyncReport};
use crate::providers::sync::lifecycle::sync_lifecycle;
use crate::providers::sync::{SyncRun, next_generation};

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
    ) -> SyncResult<AmazonSearchPage>;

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
    ) -> SyncResult<AmazonSearchPage> {
        self.api
            .search_photos(self.cookies, offset, limit, cancel)
            .await
    }

    fn page_delay(&self) -> Duration {
        self.page_delay
    }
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
) -> SyncResult<SyncReport> {
    let mut run = SyncRun::start(db, account_id, cache_purge).await?;
    let result = page_listing(&mut run, source, cancel).await;
    run.finish(result).await
}

async fn page_listing(
    run: &mut SyncRun<'_>,
    source: &dyn AmazonLibrarySource,
    cancel: &CancellationToken,
) -> SyncResult<()> {
    let account_id = run.account_id;
    let current_generation = run.cursor.sync_generation;
    let (offset, generation) = match &run.cursor.state {
        SyncState::Initializing { resume_token, .. } => match resume_token.parse::<u64>() {
            Ok(off) => (off, current_generation.max(1)),
            Err(_) => (0, next_generation(current_generation)?),
        },
        SyncState::Uninitialized | SyncState::NeedsResync | SyncState::Ready { .. } => {
            (0, next_generation(current_generation)?)
        }
    };

    let mut walk = ListingWalk::new(offset);
    loop {
        if cancel.is_cancelled() {
            return Err(SyncError::Cancelled);
        }
        if run.report.pages >= MAX_PAGES_PER_RUN {
            run.report.state = "initializing".to_string();
            return Ok(());
        }

        let page = source
            .search_page(walk.request_offset(), PAGE_LIMIT, cancel)
            .await?;
        let Some(step) = walk.advance(&page) else {
            // Resuming would ask for the same gap forever; start over instead.
            if matches!(run.cursor.state, SyncState::Initializing { .. }) {
                run.cursor = run
                    .db
                    .mark_needs_resync_if_cursor(account_id, &run.cursor, None)
                    .await?;
            }
            return Err(SyncError::Upstream(format!(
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

        let changes = LibraryPage {
            items: page.items,
            items_skipped: page.items_skipped,
            ..LibraryPage::default()
        };
        run.commit(&changes, &next_state, gen_op).await?;
        // The repeated anchor was already counted with the previous page.
        run.report.items -= usize::from(step.repeated);

        if step.is_final {
            run.report.state = "ready".to_string();
            return Ok(());
        }

        let delay = source.page_delay();
        if !delay.is_zero() {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(SyncError::Cancelled),
                () = tokio::time::sleep(delay) => {}
            }
        }
    }
}

/// Run an Amazon account's sync lifecycle around `run_sync`; see
/// [`sync_lifecycle`] for the `accounts.status` transitions.
pub async fn sync_amazon_lifecycle<F, Fut>(
    db: &Db,
    account_id: i64,
    key: &MasterKey,
    run_sync: F,
) -> SyncResult<SyncReport>
where
    F: FnOnce(AmazonCookies) -> Fut,
    Fut: Future<Output = SyncResult<SyncReport>>,
{
    sync_lifecycle(
        db,
        account_id,
        ProviderKind::Amazon,
        |account| {
            Ok(AmazonCookies::from_storage_secret(
                &account.master_token(key)?,
            )?)
        },
        run_sync,
    )
    .await
}
