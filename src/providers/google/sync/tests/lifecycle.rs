use crate::crypto::CryptoError;
use crate::crypto::{MasterKey, SecretText};
use crate::db::DbError;
use crate::db::accounts::AccountStatus;
use crate::providers::error::SyncError;

use crate::providers::model::SyncReport;
use crate::providers::sync::lifecycle::{SyncPhase, status_after_sync_error};

use super::super::sync_account_lifecycle;
use super::sync_account;
use super::{FakeSource, account_status, item, page, test_encrypted_account};

#[test]
fn status_after_sync_error_handles_all_phases_and_priors() {
    let upstream = SyncError::Upstream("503".to_string());
    let crypto = SyncError::Db(CryptoError::Failed("bad ciphertext").into());

    // NeedsRelink error always yields NeedsRelink regardless of prior or phase.
    for prior in [
        AccountStatus::Ok,
        AccountStatus::Syncing,
        AccountStatus::NeedsRelink,
    ] {
        for phase in [SyncPhase::BeforeSyncing, SyncPhase::Syncing] {
            assert_eq!(
                status_after_sync_error(prior, phase, &SyncError::NeedsRelink),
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
        .push_back(Err(SyncError::Upstream("503".to_string())));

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

    assert!(matches!(err, SyncError::Upstream(_)), "unexpected: {err:?}");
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
    assert!(
        matches!(err, SyncError::Db(DbError::Crypto(_))),
        "unexpected: {err:?}"
    );
    assert_eq!(account_status(&db, id).await, AccountStatus::NeedsRelink);
}

#[tokio::test]
async fn lifecycle_needs_relink_error_transitions_ok_account_to_needs_relink() {
    let (db, key, id) = test_encrypted_account().await;
    let fake = FakeSource::default();
    fake.states
        .lock()
        .expect("l")
        .push_back(Err(SyncError::NeedsRelink));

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

    assert!(matches!(err, SyncError::NeedsRelink), "unexpected: {err:?}");
    assert_eq!(account_status(&db, id).await, AccountStatus::NeedsRelink);
}

#[tokio::test]
async fn lifecycle_transient_error_restores_ok_account_from_syncing() {
    let (db, key, id) = test_encrypted_account().await;
    let fake = FakeSource::default();
    fake.states
        .lock()
        .expect("l")
        .push_back(Err(SyncError::Upstream("timeout".to_string())));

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

    assert!(matches!(err, SyncError::Upstream(_)), "unexpected: {err:?}");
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
        .push_back(Err(SyncError::Upstream("503".to_string())));

    let err = sync_account_lifecycle(&db, id, &key, |_creds| {
        let db = &db;
        let fake = &fake;
        async move { sync_account(db, fake, id).await }
    })
    .await
    .expect_err("upstream error must propagate");

    assert!(matches!(err, SyncError::Upstream(_)), "unexpected: {err:?}");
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
    assert!(
        matches!(err, SyncError::Db(DbError::Crypto(_))),
        "unexpected: {err:?}"
    );
    assert_eq!(account_status(&db, id).await, AccountStatus::Ok);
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
            Err(SyncError::NeedsRelink)
        }
    })
    .await
    .expect_err("stale sync propagates NeedsRelink");
    assert!(matches!(err, SyncError::NeedsRelink), "unexpected: {err:?}");

    // Freshly relinked generation-2 account must stay Ok, NOT NeedsRelink.
    assert_eq!(account_status(&db, id).await, AccountStatus::Ok);
}
