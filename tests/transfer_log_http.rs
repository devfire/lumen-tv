//! End-to-end HTTP integration and security tests for the dashboard's
//! scrolling image transfer log (`GET /v1/media/{id}/image` -> `GET /` &
//! `GET /logs/images` & `GET /assets/status-logs.js`).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::header::{
    AUTHORIZATION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE,
};
use axum::http::{Method, Request, StatusCode};
use lumen_tv::cache::{Clock, PassThroughCache};
use lumen_tv::config::CacheConfig;
use lumen_tv::crypto::{MasterKey, SecretText};
use lumen_tv::db::Db;
use lumen_tv::http::web::AdminAuth;
use lumen_tv::http::{AppState, router};
use lumen_tv::providers::{FetchMeta, ImageOrigin, MediaRef, OriginError, SizeBucket};
use serde_json::Value;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

mod common;
use common::{ManualClock, TestDir};

struct StaticOrigin(Vec<u8>);

#[async_trait]
impl ImageOrigin for StaticOrigin {
    async fn fetch_image(
        &self,
        _item: &MediaRef,
        _size: SizeBucket,
        _max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
        _cancel: &CancellationToken,
    ) -> Result<FetchMeta, OriginError> {
        out.write_all(&self.0)
            .await
            .map_err(|e| OriginError::Upstream(e.to_string()))?;
        Ok(FetchMeta {
            content_type: "image/jpeg".to_string(),
            bytes: u64::try_from(self.0.len()).expect("len"),
        })
    }
}

async fn login_cookie(state: &AppState, password: &str) -> String {
    let body = format!("password={password}");
    let resp = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .expect("login");
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    resp.headers()[SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn transfer_log_tracks_per_tv_delivery_escapes_xss_and_feeds_json_api() {
    let dir = TestDir::new("lumen-transfer-log-http");
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let master = MasterKey::generate().expect("master");
    let payload = vec![0xABu8; 24 * 1024];
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        Arc::new(StaticOrigin(payload.clone())),
        dir.path().to_path_buf(),
        CacheConfig::default(),
        clock.clone(),
    )
    .expect("cache lock");
    let auth = AdminAuth::from_master_key(&master, SecretText::new("pw-log"))
        .expect("auth")
        .with_session_ttl(3600);
    let state = AppState::builder(db, cache).with_admin_auth(auth).build();

    let acct = state
        .db
        .upsert_google_account(
            &master,
            "logs@example.com",
            &SecretText::new("master-tok"),
            "android-log",
        )
        .await
        .expect("acct");
    sqlx::query(
        "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind, width, height, content_version, taken_at, tz_offset) \
         VALUES (?, 'google', 'pk-log-1', 'dk-log-1', 'photo', 1920, 1080, 1, 1700000000000, 0)",
    )
    .bind(acct.id)
    .execute(state.db.pool())
    .await
    .expect("seed media");
    let media_id: i64 =
        sqlx::query_scalar("SELECT id FROM media_items WHERE provider_key = 'pk-log-1'")
            .fetch_one(state.db.pool())
            .await
            .expect("media id");

    // Two paired TVs, including one with an XSS payload in its name.
    let (tv1, tv1_token) = state
        .db
        .create_device_direct("Office Frame TV", &[acct.id], clock.now_ms())
        .await
        .expect("tv1");
    let xss_tv_name = "<script>alert(1)</script>";
    let (tv2, tv2_token) = state
        .db
        .create_device_direct(xss_tv_name, &[acct.id], clock.now_ms())
        .await
        .expect("tv2");

    // 1. Unauthenticated /logs/images redirects to /login.
    let unauth = router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/logs/images")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("unauth");
    assert_eq!(unauth.status(), StatusCode::SEE_OTHER);
    assert_eq!(unauth.headers()[LOCATION], "/login");

    // 2. Serve image to TV 1 (cache MISS) and TV 2 (cache HIT).
    for token in [&tv1_token, &tv2_token] {
        let resp = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/media/{media_id}/image?size=1080p"))
                    .header(AUTHORIZATION, format!("Bearer {}", token.expose()))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("img resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .expect("read body");
        assert_eq!(body.len(), payload.len());
    }

    // 3. HEAD request must not record a bogus 0-byte entry.
    let head = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri(format!("/v1/media/{media_id}/image?size=1080p"))
                .header(AUTHORIZATION, format!("Bearer {}", tv1_token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("head");
    assert_eq!(head.status(), StatusCode::OK);
    drop(head);

    // 4. Sign in and verify SSR dashboard renders both TVs and escapes XSS.
    let cookie = login_cookie(&state, "pw-log").await;
    let dash = router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("dash");
    assert_eq!(dash.status(), StatusCode::OK);
    let csp = dash.headers()[CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("connect-src 'self'"));
    assert!(!csp.contains("script-src 'unsafe-inline'"));

    let html = String::from_utf8(
        axum::body::to_bytes(dash.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("Image transfer log"));
    assert!(html.contains("Office Frame TV"));
    assert!(html.contains(&format!("#{}", tv1.id)));
    assert!(html.contains(&format!("#{}", tv2.id)));
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;")
            || html.contains("&#60;script&#62;alert(1)&#60;/script&#62;")
    );
    assert!(!html.contains(xss_tv_name));
    assert!(html.contains("24.0 KiB"));
    assert!(html.contains("/assets/status-logs.js"));

    // 5. JSON API returns both entries in order with per-TV attribution.
    let logs_resp = router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/logs/images")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("logs");
    assert_eq!(logs_resp.status(), StatusCode::OK);
    let logs_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(logs_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(logs_json["total_served"], 2);
    assert_eq!(logs_json["latest_seq"], 2);
    assert_eq!(logs_json["window_bytes"], 48 * 1024);
    let entries = logs_json["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["device_id"], tv1.id);
    assert_eq!(entries[0]["device_name"], "Office Frame TV");
    assert_eq!(entries[0]["cache_status"], "MISS");
    assert_eq!(entries[1]["device_id"], tv2.id);
    assert_eq!(entries[1]["device_name"], xss_tv_name);
    assert_eq!(entries[1]["cache_status"], "HIT");

    // Incremental poll returns only newer entries while keeping window totals.
    let delta_resp = router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/logs/images?after=1")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("delta");
    assert_eq!(delta_resp.status(), StatusCode::OK);
    let delta_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(delta_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(delta_json["total_served"], 2);
    assert_eq!(delta_json["entries"].as_array().unwrap().len(), 1);
    assert_eq!(delta_json["entries"][0]["seq"], 2);

    // Unknown query parameter rejected with 400 (`deny_unknown_fields`).
    let bad_q = router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/logs/images?smuggled=1")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("bad query");
    assert_eq!(bad_q.status(), StatusCode::BAD_REQUEST);

    // Static JS asset served with application/javascript.
    let js_resp = router(state)
        .oneshot(
            Request::builder()
                .uri("/assets/status-logs.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("js");
    assert_eq!(js_resp.status(), StatusCode::OK);
    assert_eq!(
        js_resp.headers()[CONTENT_TYPE],
        "application/javascript; charset=utf-8"
    );
}

#[tokio::test]
async fn transfer_log_marks_completed_over_real_http1_socket() {
    let dir = TestDir::new("lumen-transfer-log-http1");
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let master = MasterKey::generate().expect("master");
    // Use a payload larger than ReaderStream's default 4 KiB buffer and not a
    // multiple of 4 KiB, matching real JPEG transfers.
    let payload = vec![0xCDu8; 25_000];
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        Arc::new(StaticOrigin(payload.clone())),
        dir.path().to_path_buf(),
        CacheConfig::default(),
        clock.clone(),
    )
    .expect("cache lock");
    let state = AppState::builder(db, cache).build();

    let acct = state
        .db
        .upsert_google_account(
            &master,
            "http1@example.com",
            &SecretText::new("master-tok"),
            "android-http1",
        )
        .await
        .expect("acct");
    sqlx::query(
        "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind, width, height, content_version, taken_at, tz_offset) \
         VALUES (?, 'google', 'pk-http1-1', 'dk-http1-1', 'photo', 3840, 2160, 1, 1700000000000, 0)",
    )
    .bind(acct.id)
    .execute(state.db.pool())
    .await
    .expect("seed media");
    let media_id: i64 =
        sqlx::query_scalar("SELECT id FROM media_items WHERE provider_key = 'pk-http1-1'")
            .fetch_one(state.db.pool())
            .await
            .expect("media id");

    let (_tv, tv_token) = state
        .db
        .create_device_direct("Nvidia Shield", &[acct.id], clock.now_ms())
        .await
        .expect("tv");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let shutdown = CancellationToken::new();
    let server_shutdown = shutdown.clone();
    let server_state = state.clone();
    let server_task = tokio::spawn(async move {
        axum::serve(listener, router(server_state))
            .with_graceful_shutdown(server_shutdown.cancelled_owned())
            .await
            .expect("serve");
    });

    let client = reqwest::Client::new();
    let url = format!("http://{addr}/v1/media/{media_id}/image?size=4k");

    // Fetch twice (MISS then HIT) over real HTTP/1.1 where Hyper stops polling
    // the body as soon as Content-Length bytes are written.
    for _ in 0..2 {
        let resp = client
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {}", tv_token.expose()))
            .send()
            .await
            .expect("send");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.bytes().await.expect("bytes");
        assert_eq!(bytes.len(), payload.len());
    }

    // Give Hyper a moment to drop the completed response body after flushing.
    let snap = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let snap = state.transfer_log.snapshot(None);
            if snap.entries.len() == 2 {
                return snap;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("two entries recorded");

    assert_eq!(snap.entries.len(), 2);
    for entry in &snap.entries {
        assert!(
            entry.completed,
            "full HTTP/1.1 Content-Length transfer must be marked completed, got: {entry:?}"
        );
        assert_eq!(entry.bytes_sent, u64::try_from(payload.len()).unwrap());
        assert_eq!(entry.file_bytes, u64::try_from(payload.len()).unwrap());
    }

    shutdown.cancel();
    server_task.await.expect("server exit");
}
