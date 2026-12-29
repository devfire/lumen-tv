use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::db::sync::{DeltaCycle, SyncGenerationOp, SyncState};
use crate::model::{CollectionItem, LibraryPage};
use crate::providers::error::{SyncError, SyncResult};

use super::super::LibrarySource;
use super::super::engine::MAX_PAGES_PER_RUN;
use super::{FakeSource, item, item_count, item_keys, page, seed_ready, test_db};
use super::{sync_account, sync_account_with_cancel};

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
        db.load_sync_cursor(id).await.expect("state").state,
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
        .push_back(Err(SyncError::Upstream("503".to_string())));

    assert!(sync_account(&db, &fake1, id).await.is_err());
    // Sync token stays at S1 and mid-cycle progress (R2 -> S2) is persisted.
    assert_eq!(
        db.load_sync_cursor(id).await.expect("state").state,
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
        db.load_sync_cursor(id).await.expect("state").state,
        SyncState::Ready {
            sync_token: "S2".to_string(),
            cycle: None,
        }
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        ) -> SyncResult<LibraryPage> {
            assert_eq!(sync_token, "S1");
            self.cancel.cancel();
            Ok(page(vec![item("K1")], "R1", "S2"))
        }
        async fn page_init(
            &self,
            _resume_token: &str,
            _cancel: &CancellationToken,
        ) -> SyncResult<LibraryPage> {
            Err(SyncError::Internal("unexpected page_init".to_string()))
        }
        async fn page(
            &self,
            _resume_token: &str,
            _sync_token: &str,
            _cancel: &CancellationToken,
        ) -> SyncResult<LibraryPage> {
            Err(SyncError::Internal(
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        .push_back(Err(SyncError::Upstream("503".to_string())));
    assert!(sync_account(&db, &fake1, id).await.is_err());
    assert_eq!(
        db.load_sync_cursor(id).await.expect("state").state,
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        .push_back(Err(SyncError::Upstream("503".to_string())));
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
        db.load_sync_cursor(id).await.expect("state").state,
        SyncState::Ready {
            sync_token: "S1".to_string(),
            cycle: None,
        }
    );
}

#[tokio::test]
async fn delta_collection_deletion_removes_album_and_reports_count() {
    let (db, id) = test_db().await;
    let init_cur = db.load_sync_cursor(id).await.expect("cursor");
    db.apply_sync_page(
        id,
        &init_cur,
        &LibraryPage {
            items: vec![item("K1")],
            collections: vec![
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
            ..Default::default()
        },
        &SyncState::Ready {
            sync_token: "S1".to_string(),
            cycle: None,
        },
        SyncGenerationOp::StampAndSweep { generation: 1 },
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
