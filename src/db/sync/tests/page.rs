use crate::db::sync::{DeltaCycle, SyncGenerationOp, SyncState};
use crate::error::AppError;
use crate::model::LibraryPage;

use super::{item, test_db};

#[tokio::test]
async fn page_and_state_commit_together() {
    let (db, id) = test_db().await;
    let initial = db.load_sync_cursor(id).await.expect("cursor");
    assert_eq!(initial.sync_generation, 0);
    let next = SyncState::Initializing {
        resume_token: "R1".to_string(),
        pending_sync_token: Some("S1".to_string()),
    };
    let commit = db
        .apply_sync_page(
            id,
            &initial,
            &LibraryPage {
                items: vec![item("K1"), item("K2")],
                ..Default::default()
            },
            &next,
            SyncGenerationOp::Stamp { generation: 1 },
        )
        .await
        .expect("apply");
    let cursor = commit.cursor;
    assert_eq!(cursor.version, Some(1));
    assert_eq!(cursor.sync_generation, 1);
    assert_eq!(commit.swept_items, 0);
    assert_eq!(db.load_sync_cursor(id).await.expect("state").state, next);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM media_items WHERE account_id = ?")
        .bind(id)
        .fetch_one(db.pool())
        .await
        .expect("count");
    assert_eq!(count, 2);

    // Re-applying with the updated cursor succeeds atomically.
    let commit2 = db
        .apply_sync_page(
            id,
            &cursor,
            &LibraryPage {
                items: vec![item("K1")],
                deletions: vec!["K2".to_string()],
                ..Default::default()
            },
            &SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            },
            SyncGenerationOp::StampAndSweep { generation: 1 },
        )
        .await
        .expect("reapply");
    assert_eq!(commit2.cursor.version, Some(2));
    assert_eq!(commit2.swept_items, 0);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM media_items WHERE account_id = ?")
        .bind(id)
        .fetch_one(db.pool())
        .await
        .expect("count");
    assert_eq!(count, 1);
    assert_eq!(
        db.load_sync_cursor(id).await.expect("state").state,
        SyncState::Ready {
            sync_token: "S1".to_string(),
            cycle: None,
        }
    );
}

#[tokio::test]
async fn apply_sync_page_cas_rejects_concurrent_writers_and_rolls_back() {
    let (db, id) = test_db().await;

    // 1. Two processes both start with no sync_state row yet (version == None).
    let init_a = db.load_sync_cursor(id).await.expect("init_a");
    let init_b = db.load_sync_cursor(id).await.expect("init_b");
    assert_eq!(init_a.version, None);

    let cur_b = db
        .apply_sync_page(
            id,
            &init_b,
            &LibraryPage {
                items: vec![item("REAL")],
                ..Default::default()
            },
            &SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            },
            SyncGenerationOp::StampAndSweep { generation: 1 },
        )
        .await
        .expect("process B wins initial insert")
        .cursor;

    let err = db
        .apply_sync_page(
            id,
            &init_a,
            &LibraryPage {
                items: vec![item("GHOST_INIT")],
                ..Default::default()
            },
            &SyncState::Ready {
                sync_token: "S_A".to_string(),
                cycle: None,
            },
            SyncGenerationOp::StampAndSweep { generation: 1 },
        )
        .await
        .expect_err("process A must fail CAS on initial insert");
    assert!(matches!(err, AppError::SyncConflict), "unexpected: {err:?}");

    // 2. Both processes start from Ready{S1} (same version).
    let snap_a = cur_b.clone();
    let snap_b = cur_b;

    // Process A commits a mid-cycle page persisting DeltaCycle (bumps version).
    let mid_state = SyncState::Ready {
        sync_token: "S1".to_string(),
        cycle: Some(DeltaCycle {
            resume_token: "R1".to_string(),
            pending_sync_token: "S2".to_string(),
            trigger_next: false,
        }),
    };
    let cur_a1 = db
        .apply_sync_page(
            id,
            &snap_a,
            &LibraryPage {
                items: vec![item("MID")],
                ..Default::default()
            },
            &mid_state,
            SyncGenerationOp::Preserve,
        )
        .await
        .expect("mid-cycle commit succeeds")
        .cursor;
    assert_eq!(cur_a1.version, Some(2));

    // Process B tries to commit Ready{S_B} from its stale version-1 snapshot
    // -> must fail CAS even though token was still S1, preventing ghost items.
    let err = db
        .apply_sync_page(
            id,
            &snap_b,
            &LibraryPage {
                items: vec![item("GHOST_MID")],
                deletions: vec!["REAL".to_string()],
                ..Default::default()
            },
            &SyncState::Ready {
                sync_token: "S_B".to_string(),
                cycle: None,
            },
            SyncGenerationOp::Preserve,
        )
        .await
        .expect_err("stale mid-cycle snapshot must fail CAS");
    assert!(matches!(err, AppError::SyncConflict), "unexpected: {err:?}");

    // Verify none of the aborted ghost items were written and REAL survived.
    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT provider_key FROM media_items WHERE account_id = ? ORDER BY provider_key",
    )
    .bind(id)
    .fetch_all(db.pool())
    .await
    .expect("keys");
    assert_eq!(keys, vec!["MID".to_string(), "REAL".to_string()]);
    assert_eq!(
        db.load_sync_cursor(id).await.expect("state").state,
        mid_state
    );
}

#[tokio::test]
async fn apply_sync_page_stamp_and_sweep_isolates_accounts_and_preserves_mid_cycle_last_sync_at() {
    let (db, a1) = test_db().await;
    let a2 = sqlx::query(
        "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'other@b.c', 0)",
    )
    .execute(db.pool())
    .await
    .expect("account 2")
    .last_insert_rowid();

    // Seed account 1 with generation 1 items and account 2 with generation 0 item.
    let c1 = db.load_sync_cursor(a1).await.expect("c1");
    let c1 = db
        .apply_sync_page(
            a1,
            &c1,
            &LibraryPage {
                items: vec![item("KEEP"), item("STALE")],
                ..Default::default()
            },
            &SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            },
            SyncGenerationOp::StampAndSweep { generation: 1 },
        )
        .await
        .expect("seed a1")
        .cursor;
    let c2 = db.load_sync_cursor(a2).await.expect("c2");
    db.apply_sync_page(
        a2,
        &c2,
        &LibraryPage {
            items: vec![item("OTHER_ACCT")],
            ..Default::default()
        },
        &SyncState::Ready {
            sync_token: "S_OTHER".to_string(),
            cycle: None,
        },
        SyncGenerationOp::Preserve,
    )
    .await
    .expect("seed a2");

    // Pin last_sync_at on account 1 to a known past value and verify mid-cycle
    // delta commit does NOT overwrite it.
    sqlx::query("UPDATE sync_state SET last_sync_at = 12345 WHERE account_id = ?")
        .bind(a1)
        .execute(db.pool())
        .await
        .expect("pin last_sync_at");
    let c1 = db
        .apply_sync_page(
            a1,
            &c1,
            &LibraryPage::default(),
            &SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: Some(DeltaCycle {
                    resume_token: "R1".to_string(),
                    pending_sync_token: "S2".to_string(),
                    trigger_next: false,
                }),
            },
            SyncGenerationOp::Preserve,
        )
        .await
        .expect("mid-cycle")
        .cursor;
    let last_sync_mid: Option<i64> =
        sqlx::query_scalar("SELECT last_sync_at FROM sync_state WHERE account_id = ?")
            .bind(a1)
            .fetch_one(db.pool())
            .await
            .expect("last_sync_at");
    assert_eq!(last_sync_mid, Some(12345));

    // Transition a1 to generation 2: stamp KEEP without sweeping first, verify STALE remains.
    let c1 = db
        .apply_sync_page(
            a1,
            &c1,
            &LibraryPage {
                items: vec![item("KEEP")],
                ..Default::default()
            },
            &SyncState::Initializing {
                resume_token: "IR1".to_string(),
                pending_sync_token: Some("S3".to_string()),
            },
            SyncGenerationOp::Stamp { generation: 2 },
        )
        .await
        .expect("stamp gen 2")
        .cursor;
    let a1_keys: Vec<String> = sqlx::query_scalar(
        "SELECT provider_key FROM media_items WHERE account_id = ? ORDER BY provider_key",
    )
    .bind(a1)
    .fetch_all(db.pool())
    .await
    .expect("keys");
    assert_eq!(a1_keys, vec!["KEEP".to_string(), "STALE".to_string()]);

    // Complete init with StampAndSweep { generation: 2 } -> sweeps STALE only.
    let commit = db
        .apply_sync_page(
            a1,
            &c1,
            &LibraryPage {
                items: vec![item("NEW")],
                ..Default::default()
            },
            &SyncState::Ready {
                sync_token: "S3".to_string(),
                cycle: None,
            },
            SyncGenerationOp::StampAndSweep { generation: 2 },
        )
        .await
        .expect("sweep gen 2");
    assert_eq!(commit.swept_items, 1);

    let a1_keys: Vec<String> = sqlx::query_scalar(
        "SELECT provider_key FROM media_items WHERE account_id = ? ORDER BY provider_key",
    )
    .bind(a1)
    .fetch_all(db.pool())
    .await
    .expect("a1 keys");
    assert_eq!(a1_keys, vec!["KEEP".to_string(), "NEW".to_string()]);

    // Account 2 must be completely untouched.
    let a2_keys: Vec<String> = sqlx::query_scalar(
        "SELECT provider_key FROM media_items WHERE account_id = ? ORDER BY provider_key",
    )
    .bind(a2)
    .fetch_all(db.pool())
    .await
    .expect("a2 keys");
    assert_eq!(a2_keys, vec!["OTHER_ACCT".to_string()]);
}
