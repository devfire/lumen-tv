use crate::crypto::sha256_hex;
use crate::db::devices::{PAIRING_TTL_MS, PollOutcome};
use crate::db::{AccountId, DeviceId};
use crate::error::AppError;

use super::{assert_foreign_key_error, setup_db};

#[tokio::test]
async fn device_account_linking_rejects_missing_foreign_keys_and_rolls_back() {
    let (db, acct1) = setup_db().await;
    let acct2 = sqlx::query(
        "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'tv2@example.com', 0)",
    )
    .execute(db.pool())
    .await
    .expect("acct2")
    .last_insert_rowid();
    let missing_acct = 999_999;
    let now = 1_700_000_000_000;

    // 1. approve_pairing with a nonexistent account must fail with FK error
    //    and roll back device creation + keep the pairing pending.
    let started = db.start_pairing(now, PAIRING_TTL_MS).await.expect("start");
    let err = db
        .approve_pairing(&started.user_code, "Ghost TV", &[missing_acct], now + 50)
        .await
        .expect_err("approve with only missing account must fail");
    assert_foreign_key_error(err);

    let err = db
        .approve_pairing(
            &started.user_code,
            "Ghost TV",
            &[acct1, missing_acct],
            now + 100,
        )
        .await
        .expect_err("approve with mixed valid and missing account must fail");
    assert_foreign_key_error(err);

    let device_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(db.pool())
        .await
        .expect("device count");
    assert_eq!(
        device_count, 0,
        "failed approve_pairing must roll back device insert"
    );
    let link_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM device_accounts")
        .fetch_one(db.pool())
        .await
        .expect("link count");
    assert_eq!(
        link_count, 0,
        "failed approve_pairing must roll back earlier valid account links"
    );
    let dc_hash = sha256_hex(started.device_code.expose().as_bytes());
    assert!(
        matches!(
            db.poll_pairing(&dc_hash, now + 150).await.expect("poll"),
            PollOutcome::Pending
        ),
        "pairing must remain pending after rolled-back approval"
    );

    // 2. create_device_direct with a nonexistent account must fail and roll back.
    let err = db
        .create_device_direct("Direct Ghost TV", &[acct1, missing_acct], now + 200)
        .await
        .expect_err("create_device_direct with missing account must fail");
    assert_foreign_key_error(err);
    let device_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(db.pool())
        .await
        .expect("device count");
    assert_eq!(
        device_count, 0,
        "failed create_device_direct must roll back device insert"
    );

    // The earlier pairing can still be approved once a valid account is provided.
    let approved = db
        .approve_pairing(&started.user_code, "Recovered TV", &[acct1], now + 250)
        .await
        .expect("approve with valid account after prior failure");
    let linked = db.device_accounts(approved.id).await.expect("linked");
    assert_eq!(linked.iter().map(|a| a.id).collect::<Vec<_>>(), vec![acct1]);

    // 3. link_device_accounts with a nonexistent account must fail and roll back
    //    any earlier valid accounts in the same call.
    let (device, _tok) = db
        .create_device_direct("Valid TV", &[acct1], now + 300)
        .await
        .expect("create valid device");
    let err = db
        .link_device_accounts(device.id, &[acct2, missing_acct])
        .await
        .expect_err("link_device_accounts with missing account must fail");
    assert_foreign_key_error(err);
    let linked = db.device_accounts(device.id).await.expect("linked");
    assert_eq!(
        linked.iter().map(|a| a.id).collect::<Vec<_>>(),
        vec![acct1],
        "failed link_device_accounts must roll back valid acct2"
    );

    // 4. link_device_accounts with a nonexistent device_id must also fail.
    let err = db
        .link_device_accounts(999_999, &[acct1])
        .await
        .expect_err("link_device_accounts with missing device must fail");
    assert_foreign_key_error(err);
}

#[tokio::test]
async fn device_account_linking_deduplicates_duplicate_valid_account_ids() {
    let (db, acct1) = setup_db().await;
    let acct2 = sqlx::query(
        "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'tv2@example.com', 0)",
    )
    .execute(db.pool())
    .await
    .expect("acct2")
    .last_insert_rowid();
    let now = 1_700_000_000_000;

    // 1. approve_pairing deduplicates repeated valid account IDs.
    let started = db.start_pairing(now, PAIRING_TTL_MS).await.expect("start");
    let approved = db
        .approve_pairing(&started.user_code, "Paired TV", &[acct1, acct1], now + 100)
        .await
        .expect("approve with duplicate valid accounts");
    let linked = db.device_accounts(approved.id).await.expect("linked");
    assert_eq!(linked.iter().map(|a| a.id).collect::<Vec<_>>(), vec![acct1]);

    // 2. create_device_direct deduplicates repeated valid account IDs.
    let (direct, _tok) = db
        .create_device_direct("Direct TV", &[acct1, acct1, acct2, acct1], now + 200)
        .await
        .expect("create_device_direct with duplicate valid accounts");
    let linked = db.device_accounts(direct.id).await.expect("linked");
    assert_eq!(
        linked.iter().map(|a| a.id).collect::<Vec<_>>(),
        vec![acct1, acct2]
    );

    // 3. link_device_accounts ignores already-linked and repeated valid IDs.
    db.link_device_accounts(approved.id, &[acct1, acct2, acct2, acct1])
        .await
        .expect("link_device_accounts with duplicates");
    let linked = db.device_accounts(approved.id).await.expect("linked");
    assert_eq!(
        linked.iter().map(|a| a.id).collect::<Vec<_>>(),
        vec![acct1, acct2]
    );
}

#[tokio::test]
async fn create_device_direct_with_seed_persists_exact_seed() {
    let (db, acct) = setup_db().await;
    // High bit set exercises the u64 <-> SQLite i64 cast roundtrip.
    let seed = 0xF00D_CAFE_DEAD_BEEFu64;
    let (device, tok) = db
        .create_device_direct_with_seed("Seeded TV", &[acct], 1_700_000_000_000, seed)
        .await
        .expect("create seeded device");
    assert_eq!(device.slideshow_seed, seed);

    let token_hash = sha256_hex(tok.expose().as_bytes());
    let authed = db
        .authenticate_device(&token_hash, 1_700_000_000_000)
        .await
        .expect("auth")
        .expect("device exists");
    assert_eq!(authed.slideshow_seed, seed);
}

#[tokio::test]
async fn set_device_accounts_replaces_links_and_rejects_missing_or_pending_device() {
    let (db, acct1) = setup_db().await;
    let acct2 = sqlx::query(
        "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'two@example.com', 0)",
    )
    .execute(db.pool())
    .await
    .expect("acct2")
    .last_insert_rowid();

    let (dev, _tok) = db
        .create_device_direct("Den TV", &[], 1_000)
        .await
        .expect("create");
    assert!(db.device_accounts(dev.id).await.expect("empty").is_empty());

    db.set_device_accounts(dev.id, &[acct1, acct2])
        .await
        .expect("set both");
    let ids: Vec<i64> = db
        .device_accounts(dev.id)
        .await
        .expect("list")
        .into_iter()
        .map(|a| a.id)
        .collect();
    assert_eq!(ids, vec![acct1, acct2]);

    db.set_device_accounts(dev.id, &[acct2])
        .await
        .expect("replace with acct2");
    let ids: Vec<i64> = db
        .device_accounts(dev.id)
        .await
        .expect("list")
        .into_iter()
        .map(|a| a.id)
        .collect();
    assert_eq!(ids, vec![acct2]);

    db.set_device_accounts(dev.id, &[])
        .await
        .expect("clear all");
    assert!(
        db.device_accounts(dev.id)
            .await
            .expect("cleared")
            .is_empty()
    );

    // Missing device returns NotFound.
    let err = db
        .set_device_accounts(999_999, &[acct1])
        .await
        .expect_err("missing device");
    assert!(matches!(err, AppError::NotFound));

    // Unclaimed pending device is excluded from get_device & set_device_accounts.
    let started = db
        .start_pairing(2_000, PAIRING_TTL_MS)
        .await
        .expect("start");
    let pending = db
        .approve_pairing(&started.user_code, "Pending TV", &[], 2_500)
        .await
        .expect("approve");
    assert!(db.get_device(pending.id).await.expect("get").is_none());
    let err = db
        .set_device_accounts(pending.id, &[acct1])
        .await
        .expect_err("pending device");
    assert!(matches!(err, AppError::NotFound));
}

#[tokio::test]
async fn link_account_to_all_devices_links_only_claimed_devices_idempotently() {
    let (db, acct1) = setup_db().await;
    let (dev1, _t1) = db
        .create_device_direct("TV 1", &[], 1_000)
        .await
        .expect("dev1");
    let (dev2, _t2) = db
        .create_device_direct("TV 2", &[acct1], 1_000)
        .await
        .expect("dev2");
    let started = db
        .start_pairing(1_000, PAIRING_TTL_MS)
        .await
        .expect("start");
    let pending = db
        .approve_pairing(&started.user_code, "Pending TV", &[], 1_100)
        .await
        .expect("approve");

    // dev1 gets linked; dev2 already has acct1; pending is ignored.
    let added = db
        .link_account_to_all_devices(acct1)
        .await
        .expect("link all");
    assert_eq!(added, 1);
    assert!(
        db.device_can_access_account(DeviceId(dev1.id), AccountId(acct1))
            .await
            .expect("dev1")
    );
    assert!(
        db.device_can_access_account(DeviceId(dev2.id), AccountId(acct1))
            .await
            .expect("dev2")
    );
    assert!(
        !db.device_can_access_account(DeviceId(pending.id), AccountId(acct1))
            .await
            .expect("pending")
    );

    // Idempotent second call adds 0 rows.
    assert_eq!(
        db.link_account_to_all_devices(acct1)
            .await
            .expect("idempotent"),
        0
    );
}

#[tokio::test]
async fn revoke_device_invalidates_bearer_token_and_cascades_accounts() {
    let (db, acct) = setup_db().await;
    let (dev, tok) = db
        .create_device_direct("Bedroom TV", &[acct], 1_000)
        .await
        .expect("create");
    let tok_hash = sha256_hex(tok.expose().as_bytes());
    assert!(
        db.authenticate_device(&tok_hash, 1_500)
            .await
            .expect("auth before")
            .is_some()
    );

    assert!(db.revoke_device(dev.id).await.expect("revoke"));
    assert!(
        !db.revoke_device(dev.id)
            .await
            .expect("second revoke returns false")
    );
    assert!(
        db.authenticate_device(&tok_hash, 2_000)
            .await
            .expect("auth after")
            .is_none()
    );
    assert!(
        db.device_accounts(dev.id)
            .await
            .expect("cascaded")
            .is_empty()
    );
}
