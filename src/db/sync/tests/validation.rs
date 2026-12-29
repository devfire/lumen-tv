use crate::db::sync::{DeltaCycle, SyncGenerationOp, SyncState};

use super::test_db;

#[tokio::test]
async fn load_sync_state_rejects_missing_tokens_and_unknown_status() {
    let (db, id) = test_db().await;

    // Missing row -> Uninitialized.
    assert_eq!(
        db.load_sync_cursor(id).await.expect("missing").state,
        SyncState::Uninitialized
    );

    // Explicit uninitialized and needs_resync rows succeed.
    for (status, expected) in [
        ("uninitialized", SyncState::Uninitialized),
        ("needs_resync", SyncState::NeedsResync),
    ] {
        sqlx::query(
            "INSERT INTO sync_state (account_id, status, sync_token, resume_token) \
             VALUES (?, ?, NULL, NULL) \
             ON CONFLICT (account_id) DO UPDATE SET \
                 status = excluded.status, sync_token = NULL, resume_token = NULL, \
                 pending_sync_token = NULL, pending_trigger_next = 0",
        )
        .bind(id)
        .bind(status)
        .execute(db.pool())
        .await
        .expect("seed status");
        assert_eq!(db.load_sync_cursor(id).await.expect(status).state, expected);
    }

    // 'ready' with NULL or empty sync_token is rejected.
    for bad_token in [None, Some("")] {
        sqlx::query(
            "UPDATE sync_state SET status = 'ready', sync_token = ?, resume_token = NULL, \
             pending_sync_token = NULL, pending_trigger_next = 0 \
             WHERE account_id = ?",
        )
        .bind(bad_token)
        .bind(id)
        .execute(db.pool())
        .await
        .expect("seed bad ready");
        let err = db
            .load_sync_cursor(id)
            .await
            .expect_err("ready without sync_token must fail");
        assert!(err.to_string().contains("missing sync_token"), "{err}");
    }

    // 'ready' with half-populated delta cycle columns is rejected.
    sqlx::query(
        "UPDATE sync_state SET status = 'ready', sync_token = 'S1', resume_token = 'R1', \
         pending_sync_token = NULL, pending_trigger_next = 0 WHERE account_id = ?",
    )
    .bind(id)
    .execute(db.pool())
    .await
    .expect("seed resume without pending");
    let err = db
        .load_sync_cursor(id)
        .await
        .expect_err("resume_token without pending_sync_token must fail");
    assert!(
        err.to_string()
            .contains("resume_token without pending_sync_token"),
        "{err}"
    );

    sqlx::query(
        "UPDATE sync_state SET status = 'ready', sync_token = 'S1', resume_token = NULL, \
         pending_sync_token = 'S2', pending_trigger_next = 0 WHERE account_id = ?",
    )
    .bind(id)
    .execute(db.pool())
    .await
    .expect("seed pending without resume");
    let err = db
        .load_sync_cursor(id)
        .await
        .expect_err("pending_sync_token without resume_token must fail");
    assert!(
        err.to_string()
            .contains("pending_sync_token without resume_token"),
        "{err}"
    );

    sqlx::query(
        "UPDATE sync_state SET status = 'ready', sync_token = 'S1', resume_token = NULL, \
         pending_sync_token = NULL, pending_trigger_next = 1 WHERE account_id = ?",
    )
    .bind(id)
    .execute(db.pool())
    .await
    .expect("seed trigger without cycle");
    let err = db
        .load_sync_cursor(id)
        .await
        .expect_err("pending_trigger_next without active delta cycle must fail");
    assert!(
        err.to_string()
            .contains("pending_trigger_next without active delta cycle"),
        "{err}"
    );

    // Valid 'ready' with active delta cycle round-trips cleanly.
    sqlx::query(
        "UPDATE sync_state SET status = 'ready', sync_token = 'S1', resume_token = 'R1', \
         pending_sync_token = 'S2', pending_trigger_next = 1 WHERE account_id = ?",
    )
    .bind(id)
    .execute(db.pool())
    .await
    .expect("seed active delta cycle");
    assert_eq!(
        db.load_sync_cursor(id)
            .await
            .expect("active delta cycle")
            .state,
        SyncState::Ready {
            sync_token: "S1".to_string(),
            cycle: Some(DeltaCycle {
                resume_token: "R1".to_string(),
                pending_sync_token: "S2".to_string(),
                trigger_next: true,
            }),
        }
    );

    // 'initializing' with NULL or empty resume_token is rejected.
    for bad_token in [None, Some("")] {
        sqlx::query(
            "UPDATE sync_state SET status = 'initializing', sync_token = 'S1', \
             resume_token = ?, pending_sync_token = NULL, pending_trigger_next = 0 \
             WHERE account_id = ?",
        )
        .bind(bad_token)
        .bind(id)
        .execute(db.pool())
        .await
        .expect("seed bad initializing");
        let err = db
            .load_sync_cursor(id)
            .await
            .expect_err("initializing without resume_token must fail");
        assert!(err.to_string().contains("missing resume_token"), "{err}");
    }

    // Unknown status and negative sync_generation (bypassing CHECK) fail closed.
    sqlx::query("PRAGMA ignore_check_constraints = ON")
        .execute(db.pool())
        .await
        .expect("disable check");
    sqlx::query("UPDATE sync_state SET sync_generation = -1 WHERE account_id = ?")
        .bind(id)
        .execute(db.pool())
        .await
        .expect("seed negative gen");
    let err = db
        .load_sync_cursor(id)
        .await
        .expect_err("negative sync_generation must fail");
    assert!(
        err.to_string().contains("negative sync_generation"),
        "{err}"
    );

    sqlx::query("UPDATE sync_state SET sync_generation = 0, status = 'bogus' WHERE account_id = ?")
        .bind(id)
        .execute(db.pool())
        .await
        .expect("seed bogus status");
    sqlx::query("PRAGMA ignore_check_constraints = OFF")
        .execute(db.pool())
        .await
        .expect("enable check");
    let err = db
        .load_sync_cursor(id)
        .await
        .expect_err("unknown status must fail");
    assert!(err.to_string().contains("unknown status"), "{err}");
}

#[tokio::test]
async fn apply_sync_page_rejects_invalid_tokens_and_generation_ops() {
    let (db, id) = test_db().await;
    let cursor = db.load_sync_cursor(id).await.expect("cursor");
    let err = db
        .apply_sync_page(
            id,
            &cursor,
            &[],
            &[],
            &SyncState::Ready {
                sync_token: String::new(),
                cycle: None,
            },
            SyncGenerationOp::Preserve,
            &[],
            &[],
        )
        .await
        .expect_err("empty ready sync_token must fail");
    assert!(err.to_string().contains("empty sync_token"), "{err}");

    let err = db
        .apply_sync_page(
            id,
            &cursor,
            &[],
            &[],
            &SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: Some(DeltaCycle {
                    resume_token: String::new(),
                    pending_sync_token: "S2".to_string(),
                    trigger_next: false,
                }),
            },
            SyncGenerationOp::Preserve,
            &[],
            &[],
        )
        .await
        .expect_err("empty delta resume_token must fail");
    assert!(err.to_string().contains("empty resume_token"), "{err}");

    let err = db
        .apply_sync_page(
            id,
            &cursor,
            &[],
            &[],
            &SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: Some(DeltaCycle {
                    resume_token: "R1".to_string(),
                    pending_sync_token: String::new(),
                    trigger_next: false,
                }),
            },
            SyncGenerationOp::Preserve,
            &[],
            &[],
        )
        .await
        .expect_err("empty delta pending_sync_token must fail");
    assert!(
        err.to_string().contains("empty pending_sync_token"),
        "{err}"
    );

    let err = db
        .apply_sync_page(
            id,
            &cursor,
            &[],
            &[],
            &SyncState::Initializing {
                resume_token: String::new(),
                pending_sync_token: Some("S1".to_string()),
            },
            SyncGenerationOp::Stamp { generation: 1 },
            &[],
            &[],
        )
        .await
        .expect_err("empty initializing resume_token must fail");
    assert!(err.to_string().contains("empty resume_token"), "{err}");

    let err = db
        .apply_sync_page(
            id,
            &cursor,
            &[],
            &[],
            &SyncState::Initializing {
                resume_token: "R1".to_string(),
                pending_sync_token: Some("S1".to_string()),
            },
            SyncGenerationOp::StampAndSweep { generation: 1 },
            &[],
            &[],
        )
        .await
        .expect_err("sweep during initializing must fail");
    assert!(err.to_string().contains("cannot sweep"), "{err}");

    let err = db
        .apply_sync_page(
            id,
            &cursor,
            &[],
            &[],
            &SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: Some(DeltaCycle {
                    resume_token: "R1".to_string(),
                    pending_sync_token: "S2".to_string(),
                    trigger_next: false,
                }),
            },
            SyncGenerationOp::StampAndSweep { generation: 1 },
            &[],
            &[],
        )
        .await
        .expect_err("sweep with active delta cycle must fail");
    assert!(err.to_string().contains("cannot sweep"), "{err}");

    // Advance generation to 2, then verify decreasing generation is rejected.
    let cur2 = db
        .apply_sync_page(
            id,
            &cursor,
            &[],
            &[],
            &SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            },
            SyncGenerationOp::StampAndSweep { generation: 2 },
            &[],
            &[],
        )
        .await
        .expect("gen 2")
        .cursor;
    let err = db
        .apply_sync_page(
            id,
            &cur2,
            &[],
            &[],
            &SyncState::Ready {
                sync_token: "S2".to_string(),
                cycle: None,
            },
            SyncGenerationOp::Stamp { generation: 1 },
            &[],
            &[],
        )
        .await
        .expect_err("decreasing sync_generation must fail");
    assert!(err.to_string().contains("cannot decrease"), "{err}");
}
