//! Library sync engine: drives the persisted state machine through the
//! Google library RPCs (init paging, then delta cycles), applying every
//! page transactionally via `Db::apply_sync_page`.
//!
//! Guards (PLAN.md, from gpmc `client.py`): at most 10 delta cycles and
//! 1,000 pages per run; abort if a resume token repeats; abort if a delta
//! cycle claims more data (`trigger_next`) but the sync token did not
//! change.

use async_trait::async_trait;

use crate::db::Db;
use crate::db::sync::SyncState;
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
    async fn state(&self, sync_token: &str) -> AppResult<LibraryPage>;
    async fn page_init(&self, resume_token: &str) -> AppResult<LibraryPage>;
    async fn page(&self, resume_token: &str, sync_token: &str) -> AppResult<LibraryPage>;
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
    async fn state(&self, sync_token: &str) -> AppResult<LibraryPage> {
        self.api.library_state(self.auth, sync_token).await
    }

    async fn page_init(&self, resume_token: &str) -> AppResult<LibraryPage> {
        self.api.library_page_init(self.auth, resume_token).await
    }

    async fn page(&self, resume_token: &str, sync_token: &str) -> AppResult<LibraryPage> {
        self.api
            .library_page(self.auth, resume_token, sync_token)
            .await
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub pages: usize,
    pub items: usize,
    pub deletions: usize,
    pub state: String,
}

/// Sync one account to completion (or to the first error). On error the
/// failure is recorded in `sync_state.last_error` and the committed state
/// is left exactly at the last applied page, so the next run resumes.
pub async fn sync_account(
    db: &Db,
    source: &dyn LibrarySource,
    account_id: i64,
) -> AppResult<SyncReport> {
    let mut ctx = Ctx {
        db,
        source,
        account_id,
        report: SyncReport::default(),
    };
    let result = ctx.run().await;
    match result {
        Ok(()) => Ok(ctx.report),
        Err(e) => {
            // Recording the error is best-effort; the original error wins.
            let _ = db.set_sync_error(account_id, &e.to_string()).await;
            Err(e)
        }
    }
}

struct Ctx<'a> {
    db: &'a Db,
    source: &'a dyn LibrarySource,
    account_id: i64,
    report: SyncReport,
}

impl Ctx<'_> {
    async fn run(&mut self) -> AppResult<()> {
        match self.db.load_sync_state(self.account_id).await? {
            SyncState::Uninitialized | SyncState::NeedsResync => {
                self.init(true, String::new(), None).await
            }
            SyncState::Initializing {
                resume_token,
                pending_sync_token,
            } => self.init(false, resume_token, pending_sync_token).await,
            SyncState::Ready { sync_token } => self.delta(sync_token).await,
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

    async fn apply(&mut self, page: &LibraryPage, next: &SyncState) -> AppResult<()> {
        self.db
            .apply_sync_page(self.account_id, &page.items, &page.deletions, next)
            .await?;
        self.report.pages += 1;
        self.report.items += page.items.len();
        self.report.deletions += page.deletions.len();
        Ok(())
    }

    /// Init path: one `state` call (only when starting fresh), then
    /// `page_init` paging until the resume token runs dry.
    async fn init(
        &mut self,
        fresh: bool,
        mut resume: String,
        mut pending_sync: Option<String>,
    ) -> AppResult<()> {
        if fresh {
            self.check_page_budget()?;
            let page = self.source.state("").await?;
            if !page.sync_token.is_empty() {
                pending_sync = Some(page.sync_token.clone());
            }
            resume = self
                .apply_init_page(&page, "", pending_sync.clone())
                .await?;
            if resume.is_empty() {
                return self.finish_init(pending_sync);
            }
        }
        loop {
            self.check_page_budget()?;
            let page = self.source.page_init(&resume).await?;
            let sent = std::mem::replace(&mut resume, page.resume_token.clone());
            if !page.resume_token.is_empty() && page.resume_token == sent {
                return Err(AppError::Upstream(
                    "sync aborted: resume token did not advance".to_string(),
                ));
            }
            resume = self
                .apply_init_page(&page, &sent, pending_sync.clone())
                .await?;
            if resume.is_empty() {
                return self.finish_init(pending_sync);
            }
        }
    }

    /// Apply one init page; returns the next resume token ("" when done).
    async fn apply_init_page(
        &mut self,
        page: &LibraryPage,
        _sent_resume: &str,
        pending_sync: Option<String>,
    ) -> AppResult<String> {
        let next = if page.resume_token.is_empty() {
            SyncState::Ready {
                sync_token: pending_sync.clone().unwrap_or_default(),
            }
        } else {
            SyncState::Initializing {
                resume_token: page.resume_token.clone(),
                pending_sync_token: pending_sync,
            }
        };
        self.apply(page, &next).await?;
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
    /// `trigger_next`, bounded and cycle-guarded.
    async fn delta(&mut self, mut sync_token: String) -> AppResult<()> {
        for _cycle in 0..MAX_DELTA_CYCLES {
            self.check_page_budget()?;
            let page = self.source.state(&sync_token).await?;
            let trigger = page.trigger_next;
            let new_sync = if page.sync_token.is_empty() {
                sync_token.clone()
            } else {
                page.sync_token.clone()
            };
            let mut resume = page.resume_token.clone();
            self.apply(
                &page,
                &SyncState::Ready {
                    sync_token: new_sync.clone(),
                },
            )
            .await?;

            // Page within the cycle using the *old* sync token as context.
            while !resume.is_empty() {
                self.check_page_budget()?;
                let p = self.source.page(&resume, &sync_token).await?;
                if !p.resume_token.is_empty() && p.resume_token == resume {
                    return Err(AppError::Upstream(
                        "sync aborted: resume token did not advance".to_string(),
                    ));
                }
                resume = p.resume_token.clone();
                self.apply(
                    &p,
                    &SyncState::Ready {
                        sync_token: new_sync.clone(),
                    },
                )
                .await?;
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
        async fn state(&self, _sync: &str) -> AppResult<LibraryPage> {
            Self::take(&self.states)
        }
        async fn page_init(&self, _resume: &str) -> AppResult<LibraryPage> {
            Self::take(&self.inits)
        }
        async fn page(&self, _resume: &str, _sync: &str) -> AppResult<LibraryPage> {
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
        }
    }

    fn page(items: Vec<MediaItem>, resume: &str, sync: &str) -> LibraryPage {
        LibraryPage {
            resume_token: resume.to_string(),
            sync_token: sync.to_string(),
            trigger_next: false,
            items,
            items_skipped: 0,
            deletions: vec![],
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

    async fn item_count(db: &Db, id: i64) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM media_items WHERE account_id = ?")
            .bind(id)
            .fetch_one(db.pool())
            .await
            .expect("count")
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
                sync_token: "S1".to_string()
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
                sync_token: "S1".to_string()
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
        db.apply_sync_page(
            id,
            &[],
            &[],
            &SyncState::Ready {
                sync_token: "S1".to_string(),
            },
        )
        .await
        .expect("seed ready");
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
        db.apply_sync_page(
            id,
            &[item("OLD")],
            &[],
            &SyncState::Ready {
                sync_token: "S1".to_string(),
            },
        )
        .await
        .expect("seed");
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
                sync_token: "S2".to_string()
            }
        );
    }
}
