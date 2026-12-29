use crate::db::sync::{SyncGenerationOp, SyncState};
use crate::model::{CollectionItem, LibraryPage};

use super::{item, test_db};

#[tokio::test]
async fn request_resync_transitions_ready_and_initializing_via_cas() {
    let (db, id) = test_db().await;

    // Uninitialized -> no-op.
    assert!(!db.request_resync(id).await.expect("uninit"));
    assert_eq!(
        db.load_sync_cursor(id).await.expect("state").state,
        SyncState::Uninitialized
    );

    // Ready -> NeedsResync, preserving sync_generation and bumping version.
    let initial = db.load_sync_cursor(id).await.expect("cursor");
    let cur = db
        .apply_sync_page(
            id,
            &initial,
            &LibraryPage {
                items: vec![item("K1")],
                ..Default::default()
            },
            &SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            },
            SyncGenerationOp::StampAndSweep { generation: 3 },
        )
        .await
        .expect("ready")
        .cursor;
    assert!(db.request_resync(id).await.expect("ready -> needs_resync"));
    let after = db.load_sync_cursor(id).await.expect("after");
    assert_eq!(after.state, SyncState::NeedsResync);
    assert_eq!(after.sync_generation, 3);
    assert_eq!(after.version, cur.version.map(|v| v + 1));

    // Already NeedsResync -> no-op.
    assert!(!db.request_resync(id).await.expect("already needs_resync"));

    // Initializing -> NeedsResync.
    let init_cur = db
        .apply_sync_page(
            id,
            &after,
            &LibraryPage::default(),
            &SyncState::Initializing {
                resume_token: "R1".to_string(),
                pending_sync_token: Some("S2".to_string()),
            },
            SyncGenerationOp::Stamp { generation: 4 },
        )
        .await
        .expect("init")
        .cursor;
    assert!(db.request_resync(id).await.expect("init -> needs_resync"));
    let after_init = db.load_sync_cursor(id).await.expect("after init");
    assert_eq!(after_init.state, SyncState::NeedsResync);
    assert_eq!(after_init.sync_generation, 4);
    assert_eq!(after_init.version, init_cur.version.map(|v| v + 1));
}

#[tokio::test]
async fn migration_0009_transitions_pre_0006_ready_accounts_without_albums_to_needs_resync() {
    let (db, legacy_id) = test_db().await;
    let modern_id = sqlx::query(
        "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'modern@b.c', 0)",
    )
    .execute(db.pool())
    .await
    .expect("modern account")
    .last_insert_rowid();

    // Legacy account: Ready, has media_items with collection_key IS NULL, 0 albums.
    let c1 = db.load_sync_cursor(legacy_id).await.expect("c1");
    db.apply_sync_page(
        legacy_id,
        &c1,
        &LibraryPage {
            items: vec![item("OLD1")],
            ..Default::default()
        },
        &SyncState::Ready {
            sync_token: "S_OLD".to_string(),
            cycle: None,
        },
        SyncGenerationOp::StampAndSweep { generation: 1 },
    )
    .await
    .expect("seed legacy");

    // Modern account: Ready, already has an album.
    let c2 = db.load_sync_cursor(modern_id).await.expect("c2");
    db.apply_sync_page(
        modern_id,
        &c2,
        &LibraryPage {
            items: vec![item("NEW1")],
            collections: vec![CollectionItem {
                collection_key: "ALB1".to_string(),
                title: Some("Trip".to_string()),
                item_count: 1,
                collection_type: 1,
            }],
            ..Default::default()
        },
        &SyncState::Ready {
            sync_token: "S_NEW".to_string(),
            cycle: None,
        },
        SyncGenerationOp::StampAndSweep { generation: 1 },
    )
    .await
    .expect("seed modern");

    sqlx::raw_sql(include_str!(
        "../../../../migrations/20261208000009_resync_ready_without_albums.sql"
    ))
    .execute(db.pool())
    .await
    .expect("run 0009 migration SQL");

    assert_eq!(
        db.load_sync_cursor(legacy_id)
            .await
            .expect("legacy state")
            .state,
        SyncState::NeedsResync
    );
    assert_eq!(
        db.load_sync_cursor(modern_id)
            .await
            .expect("modern state")
            .state,
        SyncState::Ready {
            sync_token: "S_NEW".to_string(),
            cycle: None,
        }
    );
}
