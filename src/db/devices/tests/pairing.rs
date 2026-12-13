use crate::crypto::sha256_hex;
use crate::db::devices::{
    PAIRING_MAX_ATTEMPTS, PAIRING_TTL_MS, PAIRING_TTL_SECS, PollOutcome, generate_user_code,
    normalize_user_code,
};
use crate::db::{AccountId, DeviceId};

use super::setup_db;

#[test]
fn pairing_ttl_constants_stay_in_sync() {
    assert_eq!(
        PAIRING_TTL_MS,
        i64::try_from(PAIRING_TTL_SECS).unwrap() * 1_000
    );
}

#[test]
fn user_code_format_and_normalization() {
    for _ in 0..50 {
        let code = generate_user_code().expect("code");
        assert_eq!(code.len(), 9);
        assert_eq!(code.as_bytes()[4], b'-');
        assert!(!code.contains('0') && !code.contains('O'));
        assert!(!code.contains('1') && !code.contains('I') && !code.contains('L'));

        let norm = normalize_user_code(&code).expect("norm");
        assert_eq!(norm.len(), 8);
        assert_eq!(
            normalize_user_code(&format!("  {}  ", code.to_lowercase())).as_deref(),
            Some(norm.as_str())
        );
        assert_eq!(
            normalize_user_code(&code.replace('-', " ")).as_deref(),
            Some(norm.as_str())
        );
    }
    assert!(normalize_user_code("0000-0000").is_none());
    assert!(normalize_user_code("ABCD-EFG").is_none());
    assert!(normalize_user_code("ABCD-EFGHJ").is_none());
}

#[tokio::test]
async fn pairing_happy_path_is_single_use_and_stores_only_hashes() {
    let (db, acct) = setup_db().await;
    let now = 1_700_000_000_000;
    let started = db
        .start_pairing(now, PAIRING_TTL_MS)
        .await
        .expect("start pairing");
    let dc_hash = sha256_hex(started.device_code.expose().as_bytes());

    // Plaintext codes must never appear in the pairings table.
    let stored: (String, String) =
        sqlx::query_as("SELECT device_code_hash, user_code_hash FROM pairings")
            .fetch_one(db.pool())
            .await
            .expect("row");
    assert_eq!(stored.0, dc_hash);
    assert_ne!(stored.0, started.device_code.expose());
    assert_ne!(stored.1, started.user_code);

    // Before approval: poll returns Pending.
    assert!(matches!(
        db.poll_pairing(&dc_hash, now + 1000).await.expect("poll"),
        PollOutcome::Pending
    ));

    // Approve using lowercase + spaces to verify normalization.
    let device = db
        .approve_pairing(
            &started.user_code.to_lowercase().replace('-', " "),
            "Living Room TV",
            &[acct],
            now + 5_000,
        )
        .await
        .expect("approve");
    assert_eq!(device.name, "Living Room TV");

    // Second approval of the same user_code must fail (single-use).
    let dup = db
        .approve_pairing(&started.user_code, "Other TV", &[acct], now + 6_000)
        .await
        .expect_err("single-use approve");
    assert_eq!(dup.code(), "pairing_already_approved");

    // Poll now yields a fresh device_token and deletes the pairing row.
    let outcome = db
        .poll_pairing(&dc_hash, now + 10_000)
        .await
        .expect("claim");
    let token = match outcome {
        PollOutcome::Approved {
            device_id,
            device_name,
            device_token,
        } => {
            assert_eq!(device_id, device.id);
            assert_eq!(device_name, "Living Room TV");
            assert_eq!(device_token.len(), 43);
            Some(device_token)
        }
        PollOutcome::Pending => None,
    }
    .expect("expected Approved outcome");

    // Second poll with the same device_code must fail (single-use claim).
    let replay = db
        .poll_pairing(&dc_hash, now + 11_000)
        .await
        .expect_err("single-use poll");
    assert_eq!(replay.code(), "not_found");

    // Authenticate with the returned token.
    let tok_hash = sha256_hex(token.expose().as_bytes());
    let authed = db
        .authenticate_device(&tok_hash, now + 15_000)
        .await
        .expect("auth")
        .expect("some device");
    assert_eq!(authed.id, device.id);
    assert_eq!(authed.slideshow_seed, device.slideshow_seed);
    assert!(
        db.device_can_access_account(DeviceId(authed.id), AccountId(acct))
            .await
            .expect("access")
    );
}

#[tokio::test]
async fn pairing_expires_and_brute_force_locks_out_after_five_attempts() {
    let (db, acct) = setup_db().await;
    let now = 1_700_000_000_000;

    // 1. Expiry test.
    let exp = db.start_pairing(now, PAIRING_TTL_MS).await.expect("start");
    let exp_hash = sha256_hex(exp.device_code.expose().as_bytes());
    let err = db
        .approve_pairing(&exp.user_code, "TV", &[acct], now + PAIRING_TTL_MS)
        .await
        .expect_err("expired approve");
    assert_eq!(err.code(), "pairing_expired");
    let err = db
        .poll_pairing(&exp_hash, now + PAIRING_TTL_MS)
        .await
        .expect_err("expired poll");
    assert_eq!(err.code(), "pairing_expired");

    // 2. Brute-force lockout after 5 wrong guesses.
    let p = db
        .start_pairing(now + PAIRING_TTL_MS + 1, PAIRING_TTL_MS)
        .await
        .expect("start 2");
    let p_hash = sha256_hex(p.device_code.expose().as_bytes());
    let t = now + PAIRING_TTL_MS + 10;
    for _ in 0..PAIRING_MAX_ATTEMPTS {
        let err = db
            .approve_pairing("ZZZZ-ZZZZ", "Attacker", &[acct], t)
            .await
            .expect_err("bad guess");
        assert_eq!(err.code(), "not_found");
    }
    // Now even the real user_code is locked out.
    let err = db
        .approve_pairing(&p.user_code, "TV", &[acct], t + 1)
        .await
        .expect_err("locked approve");
    assert_eq!(err.code(), "pairing_locked");
    let err = db
        .poll_pairing(&p_hash, t + 1)
        .await
        .expect_err("locked poll");
    assert_eq!(err.code(), "pairing_locked");
}

#[tokio::test]
async fn pending_device_placeholder_hash_cannot_authenticate() {
    let (db, acct) = setup_db().await;
    let now = 1_700_000_000_000;
    let started = db.start_pairing(now, PAIRING_TTL_MS).await.expect("start");
    db.approve_pairing(&started.user_code, "TV", &[acct], now + 100)
        .await
        .expect("approve");
    let placeholder: String = sqlx::query_scalar("SELECT token_hash FROM devices")
        .fetch_one(db.pool())
        .await
        .expect("hash");
    assert!(placeholder.starts_with("pending:"));
    assert!(
        db.authenticate_device(&placeholder, now + 200)
            .await
            .expect("auth")
            .is_none()
    );
}

#[tokio::test]
async fn expired_approved_pairing_purges_pending_device_on_start_and_poll() {
    let (db, acct) = setup_db().await;
    let t0 = 1_700_000_000_000;

    // A real claimed device that must never be deleted by pairing expiry cleanup.
    let (claimed, _tok) = db
        .create_device_direct("Existing TV", &[acct], t0)
        .await
        .expect("claimed");

    // Pairing 1: approved at t0+100, expires at t0+PAIRING_TTL_MS without being polled.
    let p1 = db.start_pairing(t0, PAIRING_TTL_MS).await.expect("start 1");
    let pending1 = db
        .approve_pairing(&p1.user_code, "Abandoned TV 1", &[acct], t0 + 100)
        .await
        .expect("approve 1");

    // Pairing 2: started later, still active when Pairing 1 expires.
    let t_mid = t0 + PAIRING_TTL_MS / 2;
    let p2 = db
        .start_pairing(t_mid, PAIRING_TTL_MS)
        .await
        .expect("start 2");
    let p2_hash = sha256_hex(p2.device_code.expose().as_bytes());
    let pending2 = db
        .approve_pairing(&p2.user_code, "Active TV 2", &[acct], t_mid + 100)
        .await
        .expect("approve 2");

    // Unclaimed pending devices must not appear in list_devices().
    let listed = db.list_devices().await.expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, claimed.id);

    // Advance past Pairing 1 expiry (while Pairing 2 is still valid) and trigger start_pairing cleanup.
    let t_after_p1 = t0 + PAIRING_TTL_MS + 1;
    let _p3 = db
        .start_pairing(t_after_p1, PAIRING_TTL_MS)
        .await
        .expect("start 3");

    let p1_exists: Option<i64> = sqlx::query_scalar("SELECT id FROM devices WHERE id = ?")
        .bind(pending1.id)
        .fetch_optional(db.pool())
        .await
        .expect("query p1");
    assert!(
        p1_exists.is_none(),
        "expired pending device 1 must be purged"
    );

    let p1_links: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM device_accounts WHERE device_id = ?")
            .bind(pending1.id)
            .fetch_one(db.pool())
            .await
            .expect("links");
    assert_eq!(p1_links, 0, "device_accounts must cascade-delete");

    // Existing claimed device and still-active approved pairing 2 must remain intact.
    let listed = db.list_devices().await.expect("list after purge");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, claimed.id);
    let outcome2 = db
        .poll_pairing(&p2_hash, t_after_p1 + 10)
        .await
        .expect("claim p2");
    assert!(matches!(
        outcome2,
        PollOutcome::Approved { device_id, .. } if device_id == pending2.id
    ));

    // Now test expiry cleanup directly via poll_pairing on an approved pairing.
    let p4 = db
        .start_pairing(t_after_p1 + 20, PAIRING_TTL_MS)
        .await
        .expect("start 4");
    let p4_hash = sha256_hex(p4.device_code.expose().as_bytes());
    let pending4 = db
        .approve_pairing(&p4.user_code, "Abandoned TV 4", &[acct], t_after_p1 + 30)
        .await
        .expect("approve 4");

    let err = db
        .poll_pairing(&p4_hash, t_after_p1 + 20 + PAIRING_TTL_MS)
        .await
        .expect_err("expired poll");
    assert_eq!(err.code(), "pairing_expired");

    let pending_remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE token_hash LIKE 'pending:%'")
            .fetch_one(db.pool())
            .await
            .expect("pending count");
    assert_eq!(
        pending_remaining, 0,
        "no pending:... device row should remain after expiry"
    );
    let p4_links: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM device_accounts WHERE device_id = ?")
            .bind(pending4.id)
            .fetch_one(db.pool())
            .await
            .expect("p4 links");
    assert_eq!(p4_links, 0);
}

#[tokio::test]
async fn pairings_user_code_hash_enforces_unique_constraint() {
    let (db, _acct) = setup_db().await;
    let now = 1_700_000_000_000i64;
    let dc1 = sha256_hex(b"device-code-1");
    let dc2 = sha256_hex(b"device-code-2");
    let uc = sha256_hex(b"ABCD2345");

    sqlx::query(
        "INSERT INTO pairings (device_code_hash, user_code_hash, attempts, expires_at, created_at) \
         VALUES (?, ?, 0, ?, ?)",
    )
    .bind(&dc1)
    .bind(&uc)
    .bind(now + PAIRING_TTL_MS)
    .bind(now)
    .execute(db.pool())
    .await
    .expect("first pairing insert");

    let dup = sqlx::query(
        "INSERT INTO pairings (device_code_hash, user_code_hash, attempts, expires_at, created_at) \
         VALUES (?, ?, 0, ?, ?)",
    )
    .bind(&dc2)
    .bind(&uc)
    .bind(now + PAIRING_TTL_MS)
    .bind(now)
    .execute(db.pool())
    .await;
    assert!(
        dup.is_err(),
        "duplicate pairings.user_code_hash must fail UNIQUE constraint"
    );
}
