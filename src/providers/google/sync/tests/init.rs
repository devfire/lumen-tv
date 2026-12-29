use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::db::sync::SyncState;
use crate::model::LibraryPage;
use crate::providers::error::{SyncError, SyncResult};

use super::super::LibrarySource;
use super::{FakeSource, item, item_count, item_keys, page, test_db};
use super::{sync_account, sync_account_with_cancel};

#[tokio::test]
async fn init_two_pages_reaches_ready() {
    let (db, id) = test_db().await;
    let fake = FakeSource::default();
    fake.states
        .lock()
        .expect("l")
        .push_back(Ok(page(vec![item("K1"), item("K2")], "R1", "S1")));
    fake.inits
        .lock()
        .expect("l")
        .push_back(Ok(page(vec![item("K3")], "", "")));
    let report = sync_account(&db, &fake, id).await.expect("sync");
    assert_eq!(report.pages, 2);
    assert_eq!(report.items, 3);
    assert_eq!(item_count(&db, id).await, 3);
    assert_eq!(
        db.load_sync_cursor(id).await.expect("state").state,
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
        .push_back(Err(SyncError::Upstream("boom".to_string())));
    assert!(sync_account(&db, &fake, id).await.is_err());
    assert_eq!(
        db.load_sync_cursor(id).await.expect("state").state,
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        ) -> SyncResult<LibraryPage> {
            self.cancel.cancel();
            Ok(page(vec![item("K1")], "R1", "S1"))
        }
        async fn page_init(
            &self,
            _resume_token: &str,
            _cancel: &CancellationToken,
        ) -> SyncResult<LibraryPage> {
            Err(SyncError::Internal(
                "page_init must not run after cancellation".to_string(),
            ))
        }
        async fn page(
            &self,
            _resume_token: &str,
            _sync_token: &str,
            _cancel: &CancellationToken,
        ) -> SyncResult<LibraryPage> {
            Err(SyncError::Internal(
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        ) -> SyncResult<LibraryPage> {
            Ok(page(vec![item("K1")], "R1", "S1"))
        }
        async fn page_init(
            &self,
            _resume_token: &str,
            cancel: &CancellationToken,
        ) -> SyncResult<LibraryPage> {
            cancel.cancel();
            Err(SyncError::Cancelled)
        }
        async fn page(
            &self,
            _resume_token: &str,
            _sync_token: &str,
            _cancel: &CancellationToken,
        ) -> SyncResult<LibraryPage> {
            Err(SyncError::Internal("unexpected page".to_string()))
        }
    }

    let report = sync_account_with_cancel(&db, &CancelDuringPageInit, id, &cancel)
        .await
        .expect("in-flight Cancelled RPC must return clean pause Ok");
    assert_eq!(report.pages, 1);
    assert_eq!(report.items, 1);
    assert_eq!(report.state, "paused (shutdown)");
    assert_eq!(
        db.load_sync_cursor(id).await.expect("state").state,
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
