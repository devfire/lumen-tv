use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::db::Db;
use crate::db::sync::{SyncGenerationOp, SyncState};
use crate::model::{CollectionItem, LibraryPage};
use crate::providers::error::{SyncError, SyncResult};
use crate::providers::google::parse::parse_library_page;
use crate::providers::google::wire::{Wire, encode_fields};

use super::super::{LibrarySource, sync_account_lifecycle};
use super::sync_account;
use super::{FakeSource, item, item_keys, page, seed_ready, test_db, test_encrypted_account};

#[tokio::test]
async fn malformed_deletion_fails_page_without_advancing_sync_token() {
    let (db, id) = test_db().await;
    seed_ready(&db, id, &[item("TO_DELETE")], "S1").await;

    // Build a raw library page carrying sync token S2 and a malformed deletion entry.
    let bad_deletion = encode_fields(&vec![(
        1,
        Wire::Len(encode_fields(&vec![
            (1, Wire::Varint(1)),
            (2, Wire::Len(b"not-a-valid-item".to_vec())),
        ])),
    )]);
    let inner = encode_fields(&vec![
        (6, Wire::Len(b"S2".to_vec())),
        (9, Wire::Len(bad_deletion)),
    ]);
    let raw_page = encode_fields(&vec![(1, Wire::Len(inner))]);
    let parsed_err = parse_library_page(&raw_page).map_err(SyncError::from);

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
        db.load_sync_cursor(id).await.expect("state").state,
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
        async fn state(&self, _sync: &str, _cancel: &CancellationToken) -> SyncResult<LibraryPage> {
            // Simulate another process (e.g. CLI vs serve) advancing S1 -> S2
            // and deleting ALIVE while this sync's RPC was in flight.
            let cur = self.db.load_sync_cursor(self.account_id).await?;
            self.db
                .apply_sync_page(
                    self.account_id,
                    &cur,
                    &LibraryPage {
                        items: vec![item("FRESH")],
                        deletions: vec!["ALIVE".to_string()],
                        ..Default::default()
                    },
                    &SyncState::Ready {
                        sync_token: "S2".to_string(),
                        cycle: None,
                    },
                    SyncGenerationOp::Preserve,
                )
                .await?;
            // Return our stale view that still carries GHOST and S_STALE.
            Ok(page(vec![item("GHOST")], "", "S_STALE"))
        }
        async fn page_init(
            &self,
            _resume: &str,
            _cancel: &CancellationToken,
        ) -> SyncResult<LibraryPage> {
            Err(SyncError::Internal("unexpected page_init".to_string()))
        }
        async fn page(
            &self,
            _resume: &str,
            _sync: &str,
            _cancel: &CancellationToken,
        ) -> SyncResult<LibraryPage> {
            Err(SyncError::Internal("unexpected page".to_string()))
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
    assert!(matches!(err, SyncError::Conflict), "unexpected: {err:?}");

    // Winner's token S2, items (FRESH only, no GHOST), and NULL last_error
    // must remain completely intact.
    assert_eq!(
        db.load_sync_cursor(id).await.expect("state").state,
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
    delta_fake
        .states
        .lock()
        .expect("l")
        .push_back(Ok(page(vec![item("K_DEL_DELTA")], "", "S2")));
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
        &LibraryPage::default(),
        &SyncState::NeedsResync,
        SyncGenerationOp::Preserve,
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
        .push_back(Err(SyncError::Upstream("503".to_string())));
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        db.load_sync_cursor(id).await.expect("state").state,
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
        &LibraryPage::default(),
        &SyncState::NeedsResync,
        SyncGenerationOp::Preserve,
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
        db.load_sync_cursor(id).await.expect("state").state,
        SyncState::Ready {
            sync_token: "S2".to_string(),
            cycle: None,
        }
    );
}

#[tokio::test]
async fn stale_token_rejection_transitions_ready_and_initializing_to_needs_resync_and_recovers() {
    let (db, id) = test_db().await;
    // Seed Ready state with one photo and two albums (one will be swept on resync).
    let init_cur = db.load_sync_cursor(id).await.expect("cursor");
    db.apply_sync_page(
        id,
        &init_cur,
        &LibraryPage {
            items: vec![item("KEEP"), item("STALE")],
            collections: vec![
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
            ..Default::default()
        },
        &SyncState::Ready {
            sync_token: "S_STALE".to_string(),
            cycle: None,
        },
        SyncGenerationOp::StampAndSweep { generation: 1 },
    )
    .await
    .expect("seed ready");

    // 1. Delta sync encounters SyncTokenRejected -> transitions Ready -> NeedsResync.
    let rejected = FakeSource::default();
    rejected
        .states
        .lock()
        .expect("l")
        .push_back(Err(SyncError::TokenRejected(
            "HTTP 400 stale sync token".to_string(),
        )));
    let err = sync_account(&db, &rejected, id)
        .await
        .expect_err("must return SyncTokenRejected");
    assert!(matches!(err, SyncError::TokenRejected(_)), "{err:?}");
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
        &LibraryPage::default(),
        &SyncState::Initializing {
            resume_token: "R_STALE".to_string(),
            pending_sync_token: Some("S_PEND".to_string()),
        },
        SyncGenerationOp::Stamp { generation: 3 },
    )
    .await
    .expect("seed initializing");

    let init_rejected = FakeSource::default();
    init_rejected
        .inits
        .lock()
        .expect("l")
        .push_back(Err(SyncError::TokenRejected(
            "HTTP 410 expired resume token".to_string(),
        )));
    let err = sync_account(&db, &init_rejected, id)
        .await
        .expect_err("must return SyncTokenRejected");
    assert!(matches!(err, SyncError::TokenRejected(_)), "{err:?}");
    assert_eq!(
        db.load_sync_cursor(id).await.expect("state").state,
        SyncState::NeedsResync
    );
}
