use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{CONTENT_TYPE, HOST, LOCATION, ORIGIN, RETRY_AFTER, SET_COOKIE};
use axum::http::{Request, StatusCode};
use lumen_tv::http::router;
use lumen_tv::http::web::{AdminLoginRateLimiter, DEFAULT_MAX_LOGIN_FAILURES, MAX_WEB_FORM_BYTES};
use lumen_tv::sync_worker::{FixedJitter, SyncWorker};
use tower::ServiceExt;

use crate::harness::{
    FakeLinker, RecordingSyncer, assert_web_security_headers, form_post, form_post_from,
    login_and_get_cookie_and_csrf, make_builder, make_state,
};

#[tokio::test]
async fn login_rate_limiting_returns_429_and_recovers_after_window() {
    let (builder, clock, _key, _dir) = make_builder("ratelimit", Some("pw-ok")).await;
    let state = builder
        .with_admin_login_limiter(AdminLoginRateLimiter::new(
            DEFAULT_MAX_LOGIN_FAILURES,
            60_000,
        ))
        .build();

    for _ in 0..DEFAULT_MAX_LOGIN_FAILURES {
        let r = router(state.clone())
            .oneshot(form_post("/login", None, "password=nope"))
            .await
            .expect("bad login");
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    // Even the right password is rejected with 429 + Retry-After while locked.
    let r_locked = router(state.clone())
        .oneshot(form_post("/login", None, "password=pw-ok"))
        .await
        .expect("locked");
    assert_eq!(r_locked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r_locked.headers().get(RETRY_AFTER).is_some());
    assert!(r_locked.headers().get(SET_COOKIE).is_none());

    // Advance past the 60s window: login succeeds again.
    clock.advance_secs(61);
    let r_ok = router(state.clone())
        .oneshot(form_post("/login", None, "password=pw-ok"))
        .await
        .expect("recovered");
    assert_eq!(r_ok.status(), StatusCode::SEE_OTHER);
    assert!(r_ok.headers().get(SET_COOKIE).is_some());
}

#[tokio::test]
async fn csrf_unknown_fields_and_body_cap_enforced_on_all_mutating_posts() {
    let (builder, _clock, key, _dir) = make_builder("csrf", Some("pw-csrf")).await;
    let syncer = Arc::new(RecordingSyncer::immediate());
    let worker = SyncWorker::with_jitter(
        builder.db().clone(),
        syncer.clone(),
        Duration::from_secs(600),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    let linker = Arc::new(FakeLinker::ok(builder.db().clone(), key));
    let state = builder
        .with_sync_worker(worker.clone())
        .with_account_linker(linker.clone())
        .build();

    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-csrf").await;

    // Missing or wrong CSRF token -> 403 Forbidden and zero side effects.
    for uri in ["/logout", "/link", "/pair", "/sync"] {
        let r_missing = router(state.clone())
            .oneshot(form_post(uri, Some(&cookie), ""))
            .await
            .expect("missing csrf");
        assert_eq!(
            r_missing.status(),
            StatusCode::FORBIDDEN,
            "missing on {uri}"
        );

        let r_wrong = router(state.clone())
            .oneshot(form_post(uri, Some(&cookie), "csrf_token=wrong-token"))
            .await
            .expect("wrong csrf");
        assert_eq!(r_wrong.status(), StatusCode::FORBIDDEN, "wrong on {uri}");
    }
    assert_eq!(linker.calls.load(Ordering::SeqCst), 0);
    assert!(syncer.calls().is_empty());

    // Unknown form fields -> 400 Bad Request.
    for uri in ["/login", "/logout", "/link", "/pair", "/sync"] {
        let r = router(state.clone())
            .oneshot(form_post(
                uri,
                Some(&cookie),
                &format!("csrf_token={csrf}&smuggled_field=1"),
            ))
            .await
            .expect("unknown field");
        assert_eq!(
            r.status(),
            StatusCode::BAD_REQUEST,
            "unknown field on {uri}"
        );
    }

    // Body one byte over MAX_WEB_FORM_BYTES -> 413 Payload Too Large.
    let huge = format!(
        "csrf_token={csrf}&oauth_token={}",
        "a".repeat(MAX_WEB_FORM_BYTES)
    );
    let r_big = router(state.clone())
        .oneshot(form_post("/link", Some(&cookie), &huge))
        .await
        .expect("oversize");
    assert_eq!(r_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let _ = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
}

#[tokio::test]
async fn login_rate_limiter_isolates_peer_ips_enforces_global_backstop_and_blocks_xff_spoofing() {
    let (builder, clock, _key, _dir) = make_builder("login-ip-limit", Some("pw-ok")).await;
    let state = builder.clone().build();
    let attacker = SocketAddr::from(([192, 168, 1, 99], 51000));
    let admin = SocketAddr::from(([192, 168, 1, 10], 52000));

    // Attacker sends bad passwords with rotating X-Forwarded-For headers.
    for i in 0..DEFAULT_MAX_LOGIN_FAILURES {
        let r = router(state.clone())
            .oneshot(form_post_from(
                "/login",
                None,
                "password=nope",
                attacker,
                Some(&format!("10.88.0.{i}")),
            ))
            .await
            .expect("attacker fail");
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "fail #{i}");
    }

    // Attacker is locked out even with a new X-Forwarded-For and the real password.
    let r_locked = router(state.clone())
        .oneshot(form_post_from(
            "/login",
            None,
            "password=pw-ok",
            attacker,
            Some("10.88.0.250"),
        ))
        .await
        .expect("attacker locked");
    assert_eq!(r_locked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r_locked.headers().get(RETRY_AFTER).is_some());
    assert!(r_locked.headers().get(SET_COOKIE).is_none());

    // IPv4-mapped IPv6 for the attacker's IP shares the canonical IPv4 bucket.
    let attacker_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 99,
        ])),
        51001,
    );
    let r_v6_locked = router(state.clone())
        .oneshot(form_post_from(
            "/login",
            None,
            "password=pw-ok",
            attacker_v6,
            None,
        ))
        .await
        .expect("attacker v6 locked");
    assert_eq!(r_v6_locked.status(), StatusCode::TOO_MANY_REQUESTS);

    // Real admin on a distinct peer IP is NOT locked out and signs in cleanly.
    let r_admin = router(state.clone())
        .oneshot(form_post_from(
            "/login",
            None,
            "password=pw-ok",
            admin,
            None,
        ))
        .await
        .expect("admin login");
    assert_eq!(r_admin.status(), StatusCode::SEE_OTHER);
    assert!(r_admin.headers().get(SET_COOKIE).is_some());

    // Global backstop kicks in when multiple distinct hosts combine to exceed it.
    let global_state = builder
        .with_admin_login_limiter(AdminLoginRateLimiter::with_limits(2, 4, 60_000))
        .build();
    for host in [20u8, 21u8] {
        let peer = SocketAddr::from(([192, 168, 1, host], 53000));
        for _ in 0..2 {
            let r = router(global_state.clone())
                .oneshot(form_post_from("/login", None, "password=bad", peer, None))
                .await
                .expect("global fail");
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
    }
    let third = SocketAddr::from(([192, 168, 1, 22], 53000));
    let r_global = router(global_state.clone())
        .oneshot(form_post_from(
            "/login",
            None,
            "password=pw-ok",
            third,
            None,
        ))
        .await
        .expect("global locked");
    assert_eq!(r_global.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r_global.headers().get(RETRY_AFTER).is_some());

    clock.advance_secs(61);
    let r_recovered = router(global_state)
        .oneshot(form_post_from(
            "/login",
            None,
            "password=pw-ok",
            third,
            None,
        ))
        .await
        .expect("recovered");
    assert_eq!(r_recovered.status(), StatusCode::SEE_OTHER);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_login_attempts_cannot_bypass_rate_limit() {
    let (builder, _clock, _key, _dir) = make_builder("login-concurrent", Some("pw-ok")).await;
    let state = builder
        .with_admin_login_limiter(AdminLoginRateLimiter::with_limits(5, 30, 60_000))
        .build();
    let attacker = SocketAddr::from(([192, 168, 1, 77], 55000));

    let barrier = Arc::new(tokio::sync::Barrier::new(20));
    let mut handles = Vec::with_capacity(20);
    for _ in 0..20 {
        let state = state.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            router(state)
                .oneshot(form_post_from(
                    "/login",
                    None,
                    "password=wrong",
                    attacker,
                    None,
                ))
                .await
                .expect("login")
                .status()
        }));
    }

    let mut unauthorized = 0usize;
    let mut rate_limited = 0usize;
    let mut other = Vec::new();
    for h in handles {
        match h.await.expect("join") {
            StatusCode::UNAUTHORIZED => unauthorized += 1,
            StatusCode::TOO_MANY_REQUESTS => rate_limited += 1,
            status => other.push(status),
        }
    }
    assert!(other.is_empty(), "unexpected statuses: {other:?}");
    assert_eq!(
        unauthorized, 5,
        "atomic check-and-reserve must admit at most max_failures_per_ip concurrent guesses"
    );
    assert_eq!(rate_limited, 15);
}

#[tokio::test]
async fn cross_origin_and_non_form_login_posts_cannot_lock_out_admin() {
    let (state, _clock, _key, _dir) = make_state("login-cors-dos", Some("pw-safe")).await;
    let admin_ip = SocketAddr::from(([192, 168, 1, 77], 54321));

    // Spam more than DEFAULT_MAX_LOGIN_FAILURES cross-site / no-cors POSTs
    // from the admin's own PeerIp.
    for i in 0..(DEFAULT_MAX_LOGIN_FAILURES + 2) {
        let mut req = Request::post("/login")
            .header(HOST, "192.168.1.42:8080")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "cross-site")
            .body(Body::from(format!("password=wrong-{i}")))
            .expect("req");
        req.extensions_mut().insert(ConnectInfo(admin_ip));
        let resp = router(state.clone())
            .oneshot(req)
            .await
            .expect("cross-site");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_web_security_headers(&resp);
    }

    // Mismatched Origin header without Sec-Fetch-Site is also rejected with 403.
    let mut bad_origin = Request::post("/login")
        .header(HOST, "192.168.1.42:8080")
        .header(ORIGIN, "https://evil.example")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("password=wrong"))
        .expect("req");
    bad_origin.extensions_mut().insert(ConnectInfo(admin_ip));
    let resp = router(state.clone())
        .oneshot(bad_origin)
        .await
        .expect("bad origin");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Non-form Content-Type (e.g. text/plain from fetch no-cors) is rejected with 415.
    let mut text_plain = Request::post("/login")
        .header(HOST, "192.168.1.42:8080")
        .header(CONTENT_TYPE, "text/plain")
        .body(Body::from("password=wrong"))
        .expect("req");
    text_plain.extensions_mut().insert(ConnectInfo(admin_ip));
    let resp = router(state.clone())
        .oneshot(text_plain)
        .await
        .expect("text/plain");
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Legitimate same-origin admin login from the exact same PeerIp still succeeds!
    let mut legit = Request::post("/login")
        .header(HOST, "192.168.1.42:8080")
        .header(ORIGIN, "http://192.168.1.42:8080")
        .header("sec-fetch-site", "same-origin")
        .header(
            CONTENT_TYPE,
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .body(Body::from("password=pw-safe"))
        .expect("req");
    legit.extensions_mut().insert(ConnectInfo(admin_ip));
    let resp = router(state.clone())
        .oneshot(legit)
        .await
        .expect("legit login");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[LOCATION], "/");

    // Live regression: browser on http://localhost:8080/login sends
    // `Origin: null` (opaque origin) with `Sec-Fetch-Site: same-origin`.
    // Fetch metadata wins; this must log in, not 403.
    let mut localhost_null = Request::post("/login")
        .header(HOST, "localhost:8080")
        .header(ORIGIN, "null")
        .header("sec-fetch-site", "same-origin")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("password=pw-safe"))
        .expect("req");
    localhost_null
        .extensions_mut()
        .insert(ConnectInfo(admin_ip));
    let resp = router(state)
        .oneshot(localhost_null)
        .await
        .expect("localhost null-origin login");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[LOCATION], "/");
}

#[tokio::test]
async fn web_framework_rejections_include_security_headers() {
    let (state, _clock, _key, _dir) = make_state("web-headers-reject", Some("pw-hdr")).await;

    // 1. 413 Payload Too Large from DefaultBodyLimit.
    let oversize = "a=".to_string() + &"x".repeat(MAX_WEB_FORM_BYTES + 128);
    let r_413 = router(state.clone())
        .oneshot(form_post("/login", None, &oversize))
        .await
        .expect("413");
    assert_eq!(r_413.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_web_security_headers(&r_413);

    // 2. 405 Method Not Allowed (GET on POST-only /logout).
    let r_405 = router(state.clone())
        .oneshot(Request::get("/logout").body(Body::empty()).expect("req"))
        .await
        .expect("405");
    assert_eq!(r_405.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_web_security_headers(&r_405);

    // 3. 400 Bad Request from Query<LoginQuery> rejection (duplicate `next` param).
    let r_400 = router(state)
        .oneshot(
            Request::get("/login?next=/&next=/pair")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("400");
    assert_eq!(r_400.status(), StatusCode::BAD_REQUEST);
    assert_web_security_headers(&r_400);
}
