use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION};
use axum::http::{Request, StatusCode};
use lumen_tv::cache::Clock;
use lumen_tv::crypto::SecretText;
use lumen_tv::db::sync::{SyncGenerationOp, SyncState};
use lumen_tv::http::web::AdminLoginRateLimiter;
use lumen_tv::http::{router, serve};
use lumen_tv::sync_worker::{FixedJitter, SyncWorker};
use tokio::sync::Notify;
use tower::ServiceExt;

use crate::harness::{
    RecordingSyncer, body_string, form_post, login_and_get_cookie_and_csrf, make_builder,
};

#[tokio::test]
async fn status_page_escapes_stored_xss_ignores_unknown_flash_and_triggers_sync() {
    let (builder, clock, key, _dir) = make_builder("xss-sync", Some("pw-xss")).await;
    let xss_payload = "<script>alert(1)</script>";
    let acct = builder
        .db()
        .upsert_google_account(
            &key,
            "user@example.com",
            &SecretText::new("master"),
            "android-1",
        )
        .await
        .expect("acct");
    builder
        .db()
        .set_sync_error(acct.id, &format!("boom {xss_payload}"))
        .await
        .expect("set error");
    builder
        .db()
        .create_device_direct(&format!("TV {xss_payload}"), &[acct.id], clock.now_ms())
        .await
        .expect("device");

    let gate = Arc::new(Notify::new());
    let syncer = Arc::new(RecordingSyncer::gated(gate.clone()));
    let worker = SyncWorker::with_jitter(
        builder.db().clone(),
        syncer.clone(),
        Duration::from_secs(600),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    let state = builder.with_sync_worker(worker.clone()).build();

    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-xss").await;

    // Request status page with an attacker-supplied `?msg=<script>...`:
    // unknown flash keys are dropped, and DB XSS payloads are HTML-escaped.
    let resp = router(state.clone())
        .oneshot(
            Request::get("/?msg=%3Cscript%3Ealert(2)%3C/script%3E")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("status");
    assert_eq!(resp.status(), StatusCode::OK);
    let csp = resp.headers()[CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("default-src 'none'"));
    let html = body_string(resp).await;
    assert!(
        !html.contains(xss_payload),
        "live <script> tag must never appear"
    );
    assert!(
        !html.contains("alert(2)"),
        "unknown flash query must be ignored"
    );
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;")
            || html.contains("&#60;script&#62;alert(1)&#60;/script&#62;"),
        "stored XSS payload must be rendered escaped"
    );

    // First POST /sync starts the gated sync; second while running reports already_running.
    let started = syncer.started.notified();
    let r1 = router(state.clone())
        .oneshot(form_post(
            "/sync",
            Some(&cookie),
            &format!("csrf_token={csrf}&account_id={}", acct.id),
        ))
        .await
        .expect("sync 1");
    assert_eq!(r1.status(), StatusCode::SEE_OTHER);
    assert_eq!(r1.headers()[LOCATION], "/?msg=sync_started");
    started.await;

    let r2 = router(state.clone())
        .oneshot(form_post(
            "/sync",
            Some(&cookie),
            &format!("csrf_token={csrf}&account_id={}", acct.id),
        ))
        .await
        .expect("sync 2");
    assert_eq!(r2.status(), StatusCode::SEE_OTHER);
    assert_eq!(r2.headers()[LOCATION], "/?msg=sync_already_running");

    gate.notify_waiters();
    let report = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    assert!(!report.timed_out);
    assert_eq!(syncer.calls(), vec![acct.id]);
}

#[tokio::test]
async fn post_sync_full_mode_transitions_account_to_needs_resync_and_rejects_invalid_mode() {
    let (builder, _clock, key, _dir) = make_builder("web-full-resync", Some("pw-resync")).await;
    let account_id = builder
        .db()
        .upsert_google_account(
            &key,
            "resync@example.com",
            &SecretText::new("master-tok"),
            "android-1",
        )
        .await
        .expect("seed account")
        .id;
    let initial = builder
        .db()
        .load_sync_cursor(account_id)
        .await
        .expect("cursor");
    builder
        .db()
        .apply_sync_page(
            account_id,
            &initial,
            &[],
            &[],
            &SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            },
            SyncGenerationOp::StampAndSweep { generation: 1 },
            &[],
            &[],
        )
        .await
        .expect("seed ready");

    let gate = Arc::new(tokio::sync::Notify::new());
    let syncer = Arc::new(RecordingSyncer::gated(Arc::clone(&gate)));
    let worker = SyncWorker::new(builder.db().clone(), syncer, Duration::from_secs(3600));
    let state = builder.with_sync_worker(worker.clone()).build();

    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-resync").await;

    // Invalid mode is rejected with 400 without touching sync_state.
    let bad = router(state.clone())
        .oneshot(form_post(
            "/sync",
            Some(&cookie),
            &format!("csrf_token={csrf}&account_id={account_id}&mode=bogus"),
        ))
        .await
        .expect("bad mode");
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        state
            .db
            .load_sync_cursor(account_id)
            .await
            .expect("state")
            .state,
        SyncState::Ready {
            sync_token: "S1".to_string(),
            cycle: None,
        }
    );

    // Valid mode=full transitions Ready -> NeedsResync and starts background sync.
    let resp = router(state.clone())
        .oneshot(form_post(
            "/sync",
            Some(&cookie),
            &format!("csrf_token={csrf}&account_id={account_id}&mode=full"),
        ))
        .await
        .expect("full resync");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[LOCATION], "/?msg=resync_started");
    assert_eq!(
        state
            .db
            .load_sync_cursor(account_id)
            .await
            .expect("state")
            .state,
        SyncState::NeedsResync
    );

    gate.notify_waiters();
    worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(5))
        .await;
}

#[tokio::test]
async fn serve_graceful_shutdown_flips_readiness_and_drains_sync_worker() {
    let (builder, _clock, key, _dir) = make_builder("serve-drain", Some("pw-drain")).await;
    let acct = builder
        .db()
        .upsert_google_account(
            &key,
            "drain@example.com",
            &SecretText::new("master"),
            "android-drain",
        )
        .await
        .expect("acct");

    let gate = Arc::new(Notify::new());
    let syncer = Arc::new(RecordingSyncer::gated(gate.clone()));
    let worker = SyncWorker::with_jitter(
        builder.db().clone(),
        syncer.clone(),
        Duration::from_secs(600),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    worker.start_periodic();
    let state = builder.with_sync_worker(worker.clone()).build();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let shutdown_notify = Arc::new(Notify::new());
    let shutdown_wait = shutdown_notify.clone();

    let server_handle = tokio::spawn({
        let state = state.clone();
        async move {
            serve(
                listener,
                state,
                async move { shutdown_wait.notified().await },
                Duration::from_secs(5),
            )
            .await
        }
    });

    // Start an in-flight sync task and wait until it is running.
    let started = syncer.started.notified();
    worker.trigger_account(acct.id).await.expect("trigger");
    started.await;

    // Signal shutdown: readiness must flip to 503 while liveness stays 200.
    shutdown_notify.notify_one();
    for _ in 0..50 {
        if state.is_draining() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(state.is_draining());

    let ready = router(state.clone())
        .oneshot(Request::get("/readyz").body(Body::empty()).expect("req"))
        .await
        .expect("readyz");
    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);

    let health = router(state.clone())
        .oneshot(Request::get("/healthz").body(Body::empty()).expect("req"))
        .await
        .expect("healthz");
    assert_eq!(health.status(), StatusCode::OK);

    // Server drains cleanly (CancellationToken wakes both scheduler and gated syncer).
    let report = server_handle.await.expect("join server").expect("serve ok");
    assert!(!report.is_truncated());
    assert!(
        report.sync.completed >= 2,
        "scheduler + account sync drained"
    );
    assert_eq!(report.sync.panicked, 0);
}

#[tokio::test]
async fn serve_populates_connect_info_for_per_ip_rate_limiting() {
    let (builder, _clock, _key, _dir) = make_builder("serve-connect-info", Some("pw-tcp")).await;
    let state = builder
        .with_admin_login_limiter(AdminLoginRateLimiter::with_limits(2, 10, 60_000))
        .build();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let shutdown = Arc::new(Notify::new());
    let shutdown_wait = Arc::clone(&shutdown);

    let server_handle = tokio::spawn(async move {
        serve(
            listener,
            state,
            async move { shutdown_wait.notified().await },
            Duration::from_secs(5),
        )
        .await
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
    let login_url = format!("http://{addr}/login");
    for _ in 0..2 {
        let resp = client
            .post(&login_url)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body("password=wrong")
            .send()
            .await
            .expect("send bad login");
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    }
    let locked = client
        .post(&login_url)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body("password=pw-tcp")
        .send()
        .await
        .expect("send locked login");
    assert_eq!(locked.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    let pair_resp = client
        .post(format!("http://{addr}/v1/pair"))
        .send()
        .await
        .expect("send pair");
    assert_eq!(pair_resp.status(), reqwest::StatusCode::OK);

    shutdown.notify_one();
    let report = server_handle.await.expect("join server").expect("serve ok");
    assert!(!report.is_truncated());
}
