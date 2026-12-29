use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{COOKIE, LOCATION};
use axum::http::{Request, StatusCode};
use lumen_tv::cache::Clock;
use lumen_tv::crypto::SecretText;
use lumen_tv::http::router;
use lumen_tv::providers::google::GoogleAuthCache;
use lumen_tv::providers::google::auth::GoogleAuth;
use lumen_tv::providers::google::sync::AccountCredentials;
use lumen_tv::sync_worker::{FixedJitter, SyncWorker};
use tokio::sync::Notify;
use tower::ServiceExt;

use crate::harness::{
    FakeLinker, RecordingSyncer, body_string, form_post, login_and_get_cookie_and_csrf,
    make_builder,
};

#[tokio::test]
async fn web_google_link_triggers_sync_and_failures_never_reflect_oauth_token() {
    let (builder, _clock, key, _dir) = make_builder("link-web", Some("pw-link")).await;
    let syncer = Arc::new(RecordingSyncer::immediate());
    let worker = SyncWorker::with_jitter(
        builder.db().clone(),
        syncer.clone(),
        Duration::from_secs(600),
        Arc::new(FixedJitter(Duration::ZERO)),
    );

    // Failing linker first: oauth_token must never appear in the HTML response.
    let failing_state = builder
        .clone()
        .with_sync_worker(worker.clone())
        .with_account_linker(Arc::new(FakeLinker::failing(
            builder.db().clone(),
            Arc::clone(&key),
            "BadAuthentication",
        )))
        .build();
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&failing_state, "pw-link").await;
    let secret_cookie = "oauth2_4/SUPER_SENSITIVE_SINGLE_USE_COOKIE_VALUE";
    let r_fail = router(failing_state)
        .oneshot(form_post(
            "/link",
            Some(&cookie),
            &format!("csrf_token={csrf}&oauth_token={secret_cookie}"),
        ))
        .await
        .expect("link fail");
    assert_eq!(r_fail.status(), StatusCode::BAD_GATEWAY);
    let fail_html = body_string(r_fail).await;
    assert!(
        !fail_html.contains(secret_cookie),
        "failed link page must never echo oauth_token"
    );

    // Successful linker persists account and triggers background sync.
    let ok_linker = Arc::new(FakeLinker::ok(builder.db().clone(), key));
    let ok_state = builder
        .with_sync_worker(worker.clone())
        .with_account_linker(ok_linker)
        .build();
    let sync_done = syncer.notify.notified();
    let r_ok = router(ok_state.clone())
        .oneshot(form_post(
            "/link",
            Some(&cookie),
            &format!("csrf_token={csrf}&oauth_token={secret_cookie}"),
        ))
        .await
        .expect("link ok");
    assert_eq!(r_ok.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_ok.headers()[LOCATION], "/?msg=account_linked");

    sync_done.await;
    let accounts = ok_state.db.list_accounts().await.expect("accounts");
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].email.as_deref(), Some("linked@example.com"));
    assert_eq!(syncer.calls(), vec![accounts[0].id]);

    let _ = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
}

#[tokio::test]
async fn web_google_link_maps_sync_outcomes_to_accurate_flash() {
    // 1. No sync_worker configured -> redirects to account_linked_no_sync (warning banner).
    let (builder, _clock, key, _dir) = make_builder("link-flash", Some("pw-flash")).await;
    let linker = Arc::new(FakeLinker::ok(builder.db().clone(), Arc::clone(&key)));
    let no_worker_state = builder.clone().with_account_linker(linker.clone()).build();
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&no_worker_state, "pw-flash").await;

    let r_no_worker = router(no_worker_state.clone())
        .oneshot(form_post(
            "/link",
            Some(&cookie),
            &format!("csrf_token={csrf}&oauth_token=tok-1"),
        ))
        .await
        .expect("link without worker");
    assert_eq!(r_no_worker.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        r_no_worker.headers()[LOCATION],
        "/?msg=account_linked_no_sync"
    );
    let html_no_worker = body_string(
        router(no_worker_state)
            .oneshot(
                Request::get("/?msg=account_linked_no_sync")
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("status"),
    )
    .await;
    assert!(html_no_worker.contains("banner-warn"));
    assert!(!html_no_worker.contains("background sync triggered"));

    // 2. Sync already running for this account -> trigger_account_after_relink returns Queued.
    let gate = Arc::new(Notify::new());
    let syncer = Arc::new(RecordingSyncer::gated(Arc::clone(&gate)));
    let worker = SyncWorker::with_jitter(
        builder.db().clone(),
        syncer.clone(),
        Duration::from_secs(600),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    let acct = builder
        .db()
        .list_accounts()
        .await
        .expect("accounts")
        .into_iter()
        .next()
        .expect("linked account");
    let started = syncer.started.notified();
    worker.trigger_account(acct.id).await.expect("start sync");
    started.await;

    let queued_state = builder
        .with_sync_worker(worker.clone())
        .with_account_linker(linker.clone())
        .build();
    let r_queued = router(queued_state.clone())
        .oneshot(form_post(
            "/link",
            Some(&cookie),
            &format!("csrf_token={csrf}&oauth_token=tok-2"),
        ))
        .await
        .expect("link while syncing");
    assert_eq!(r_queued.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        r_queued.headers()[LOCATION],
        "/?msg=account_linked_sync_queued"
    );
    let html_queued = body_string(
        router(queued_state.clone())
            .oneshot(
                Request::get("/?msg=account_linked_sync_queued")
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("status queued"),
    )
    .await;
    assert!(html_queued.contains("queued behind the current run"));

    // 3. Worker shutting down -> trigger_account_after_relink returns ShuttingDown.
    worker.begin_shutdown();
    gate.notify_waiters();
    let r_shutdown = router(queued_state.clone())
        .oneshot(form_post(
            "/link",
            Some(&cookie),
            &format!("csrf_token={csrf}&oauth_token=tok-3"),
        ))
        .await
        .expect("link while shutting down");
    assert_eq!(r_shutdown.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        r_shutdown.headers()[LOCATION],
        "/?msg=account_linked_shutting_down"
    );
    let html_shutdown = body_string(
        router(queued_state)
            .oneshot(
                Request::get("/?msg=account_linked_shutting_down")
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("status shutdown"),
    )
    .await;
    assert!(html_shutdown.contains("banner-warn"));
    assert!(html_shutdown.contains("shutting down"));

    let _ = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
}

#[tokio::test]
async fn web_link_checkbox_grants_existing_paired_tvs_access() {
    let (builder, clock, key, _dir) = make_builder("link-all-tvs", Some("pw-link")).await;
    let linker = Arc::new(FakeLinker::ok(builder.db().clone(), Arc::clone(&key)));
    let state = builder.with_account_linker(linker).build();
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-link").await;

    let (tv, _tok) = state
        .db
        .create_device_direct("Living Room TV", &[], clock.now_ms())
        .await
        .expect("create tv");

    let link_page = router(state.clone())
        .oneshot(
            Request::get("/link")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get link");
    assert_eq!(link_page.status(), StatusCode::OK);
    let html = body_string(link_page).await;
    assert!(html.contains("name=\"link_all_devices\""));
    assert!(html.contains("1 paired TV(s)"));

    let resp = router(state.clone())
        .oneshot(form_post(
            "/link",
            Some(&cookie),
            &format!("csrf_token={csrf}&oauth_token=oauth2_4/test-cookie&link_all_devices=1"),
        ))
        .await
        .expect("post link");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let linked = state.db.device_accounts(tv.id).await.expect("device accts");
    assert_eq!(linked.len(), 1);
    assert_eq!(linked[0].email.as_deref(), Some("linked@example.com"));
}

#[tokio::test]
async fn web_account_unlink_deletes_rows_clears_auth_and_reaps_cache_files() {
    let (builder, clock, key, dir) = make_builder("acct-unlink", Some("pw-un")).await;
    let auth_cache = Arc::new(GoogleAuthCache::new(
        builder.db().clone(),
        Arc::clone(&key),
        GoogleAuth::new().expect("auth"),
    ));
    let syncer = Arc::new(RecordingSyncer::immediate());
    let worker = SyncWorker::with_jitter(
        builder.db().clone(),
        syncer,
        Duration::from_secs(3600),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    let state = builder
        .with_auth_cache(Arc::clone(&auth_cache))
        .with_sync_worker(worker.clone())
        .build();

    let acct = state
        .db
        .upsert_google_account(
            &key,
            "old@example.com",
            &SecretText::new("master-old"),
            "aid-1",
        )
        .await
        .expect("acct");
    let (tv, _tok) = state
        .db
        .create_device_direct("TV", &[acct.id], clock.now_ms())
        .await
        .expect("tv");

    // Populate GoogleAuthCache for this account.
    auth_cache
        .get_or_insert_with_credentials(
            acct.id,
            AccountCredentials {
                email: "old@example.com".to_string(),
                master_token: SecretText::new("master-old"),
                android_id: "aid-1".to_string(),
                secret_generation: acct.secret_generation,
                secret_fingerprint: "fp1".to_string(),
            },
        )
        .expect("seed auth cache");
    assert_eq!(
        auth_cache.cached_generation(acct.id),
        Some(acct.secret_generation)
    );

    // Seed a cached image file on disk + DB row for this account.
    let rel_path = "ab/cd/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.jpg";
    let full_path = dir.path().join(rel_path);
    std::fs::create_dir_all(full_path.parent().unwrap()).expect("mkdir");
    std::fs::write(&full_path, b"\xff\xd8\xff\xe0cached-jpg").expect("write");
    sqlx::query(
        "INSERT INTO cache_entries (key, account_id, path, bytes, content_type, etag, fetched_at, last_access) \
         VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', ?, ?, 14, 'image/jpeg', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 1000, 1000)",
    )
    .bind(acct.id)
    .bind(rel_path)
    .execute(state.db.pool())
    .await
    .expect("seed cache row");

    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-un").await;

    // Bad CSRF rejected with 403; account and file remain untouched.
    let bad = router(state.clone())
        .oneshot(form_post(
            &format!("/accounts/{}/unlink", acct.id),
            Some(&cookie),
            "csrf_token=bad",
        ))
        .await
        .expect("bad csrf");
    assert_eq!(bad.status(), StatusCode::FORBIDDEN);
    assert!(full_path.exists());

    // Valid CSRF unlinks account, drops auth cache, and deletes cached file on disk.
    let ok = router(state.clone())
        .oneshot(form_post(
            &format!("/accounts/{}/unlink", acct.id),
            Some(&cookie),
            &format!("csrf_token={csrf}"),
        ))
        .await
        .expect("unlink");
    assert_eq!(ok.status(), StatusCode::SEE_OTHER);
    assert_eq!(ok.headers()[LOCATION], "/?msg=account_unlinked");

    assert!(state.db.get_account(acct.id).await.expect("get").is_none());
    assert!(
        state
            .db
            .device_accounts(tv.id)
            .await
            .expect("tv accts")
            .is_empty()
    );
    assert_eq!(auth_cache.cached_generation(acct.id), None);
    assert!(
        !full_path.exists(),
        "cached image file must be reaped promptly"
    );

    // Second unlink returns 404.
    let second = router(state)
        .oneshot(form_post(
            &format!("/accounts/{}/unlink", acct.id),
            Some(&cookie),
            &format!("csrf_token={csrf}"),
        ))
        .await
        .expect("second");
    assert_eq!(second.status(), StatusCode::NOT_FOUND);

    worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(5))
        .await;
}

#[tokio::test]
async fn web_amazon_link_reports_failure_and_success_as_amazon() {
    let (builder, _clock, key, _dir) = make_builder("link-amazon", Some("pw-amz")).await;
    let failing_state = builder
        .clone()
        .with_account_linker(Arc::new(FakeLinker::failing(
            builder.db().clone(),
            Arc::clone(&key),
            "boom",
        )))
        .build();
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&failing_state, "pw-amz").await;
    let form = format!(
        "csrf_token={csrf}&email=a%40example.com&session_id=s1&ubid=u1&at=SECRET_AT&tld=de"
    );

    let failed = router(failing_state)
        .oneshot(form_post("/link/amazon", Some(&cookie), &form))
        .await
        .expect("link fail");
    assert_eq!(failed.status(), StatusCode::BAD_GATEWAY);
    let html = body_string(failed).await;
    assert!(html.contains("Amazon Photos verification failed"));
    assert!(!html.contains("SECRET_AT"));

    let linker = Arc::new(FakeLinker::ok(builder.db().clone(), key));
    let ok_state = builder.with_account_linker(linker).build();
    let linked = router(ok_state.clone())
        .oneshot(form_post("/link/amazon", Some(&cookie), &form))
        .await
        .expect("link ok");
    assert_eq!(linked.status(), StatusCode::SEE_OTHER);
    assert_eq!(linked.headers()[LOCATION], "/?msg=account_linked_no_sync");
    let status_html = body_string(
        router(ok_state)
            .oneshot(
                Request::get("/?msg=account_linked_no_sync")
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("status"),
    )
    .await;
    assert!(status_html.contains("Account linked, but"));
    assert!(!status_html.contains("Google account"));
}
