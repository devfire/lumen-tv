//! End-to-end HTTP integration, security, and resilience tests for Step 6:
//! - Web admin fail-closed behavior when `LUMEN_ADMIN_PASSWORD` is unset
//! - Admin login, constant-time password check, signed expiring `HttpOnly; SameSite=Lax`
//!   session cookies, open-redirect blocking, and logout
//! - Sliding-window login rate limiting (`429` + `Retry-After`)
//! - CSRF token enforcement, unknown-field rejection, and body caps on all POSTs
//! - Web TV pairing approval (`/pair`) integrated with `/v1/pair` + `/v1/pair/poll`
//! - Web Google linking (`/link`) + automatic background sync trigger + secret non-reflection
//! - Status dashboard (`/`), stored-XSS escaping, CSP headers, and on-demand `/sync`
//! - Real-server graceful shutdown draining both HTTP and `SyncWorker`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST, LOCATION, ORIGIN,
    REFERRER_POLICY, RETRY_AFTER, SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{Request, StatusCode};
use lumen_tv::cache::{Clock, PassThroughCache};
use lumen_tv::config::CacheConfig;
use lumen_tv::crypto::{MasterKey, SecretText};
use lumen_tv::db::Db;
use lumen_tv::db::accounts::Account;
use lumen_tv::error::{AppError, AppResult};
use lumen_tv::http::web::{
    AccountLinker, AdminAuth, AdminLoginRateLimiter, DEFAULT_MAX_LOGIN_FAILURES,
    MAX_WEB_FORM_BYTES, SESSION_COOKIE_NAME,
};
use lumen_tv::http::{AppState, router, serve};
use lumen_tv::providers::google::sync::SyncReport;
use lumen_tv::providers::{FetchMeta, ImageOrigin, MediaRef, OriginError, SizeBucket};
use lumen_tv::sync_worker::{AccountSyncer, FixedJitter, SyncWorker};
use serde_json::Value;
use tokio::io::AsyncWrite;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).expect("rng");
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("lumen-web-test-{label}-{hex}"));
        std::fs::create_dir_all(&path).expect("mkdir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

struct ManualClock(AtomicI64);

impl ManualClock {
    fn new(start_ms: i64) -> Self {
        Self(AtomicI64::new(start_ms))
    }

    fn advance_secs(&self, secs: i64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct UnusedOrigin;

#[async_trait]
impl ImageOrigin for UnusedOrigin {
    async fn fetch_image(
        &self,
        _item: &MediaRef,
        _size: SizeBucket,
        _max_bytes: u64,
        _out: &mut (dyn AsyncWrite + Send + Unpin),
        _cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<FetchMeta, OriginError> {
        Err(OriginError::NotFound)
    }
}

struct FakeLinker {
    db: Db,
    key: Arc<MasterKey>,
    fail_with: Mutex<Option<String>>,
    calls: AtomicUsize,
}

impl FakeLinker {
    fn ok(db: Db, key: Arc<MasterKey>) -> Self {
        Self {
            db,
            key,
            fail_with: Mutex::new(None),
            calls: AtomicUsize::new(0),
        }
    }

    fn failing(db: Db, key: Arc<MasterKey>, msg: &str) -> Self {
        Self {
            db,
            key,
            fail_with: Mutex::new(Some(msg.to_string())),
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl AccountLinker for FakeLinker {
    async fn link_google(&self, oauth_token: &SecretText) -> AppResult<Account> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(msg) = self.fail_with.lock().unwrap().clone() {
            return Err(AppError::Upstream(msg));
        }
        self.db
            .upsert_google_account(
                &self.key,
                "linked@example.com",
                &SecretText::new(format!("master-from-{}", oauth_token.expose())),
                "android-web-1",
            )
            .await
    }
}

struct RecordingSyncer {
    calls: Mutex<Vec<i64>>,
    notify: Notify,
    gate: Option<Arc<Notify>>,
    started: Notify,
}

impl RecordingSyncer {
    fn immediate() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            notify: Notify::new(),
            gate: None,
            started: Notify::new(),
        }
    }

    fn gated(gate: Arc<Notify>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            notify: Notify::new(),
            gate: Some(gate),
            started: Notify::new(),
        }
    }

    fn calls(&self) -> Vec<i64> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl AccountSyncer for RecordingSyncer {
    async fn sync_account(
        &self,
        account_id: i64,
        cancel: CancellationToken,
    ) -> AppResult<SyncReport> {
        self.calls.lock().unwrap().push(account_id);
        self.started.notify_waiters();
        if let Some(gate) = &self.gate {
            tokio::select! {
                () = gate.notified() => {}
                () = cancel.cancelled() => {}
            }
        }
        self.notify.notify_waiters();
        Ok(SyncReport {
            pages: 1,
            items: 1,
            items_skipped: 0,
            collections: 0,
            collections_skipped: 0,
            deletions: 0,
            collection_deletions: 0,
            swept_albums: 0,
            state: "ready".to_string(),
        })
    }
}

async fn make_state(
    label: &str,
    admin_password: Option<&str>,
) -> (AppState, Arc<ManualClock>, Arc<MasterKey>, TestDir) {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let dir = TestDir::new(label);
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let key = Arc::new(MasterKey::generate().expect("key"));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        Arc::new(UnusedOrigin),
        dir.path().to_path_buf(),
        CacheConfig::default(),
        clock.clone(),
    );
    let mut state = AppState::new(db, cache);
    if let Some(pw) = admin_password {
        state = state.with_admin_auth(
            AdminAuth::from_master_key(&key, SecretText::new(pw)).with_session_ttl(3600),
        );
    }
    (state, clock, key, dir)
}

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("read body");
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

fn form_post(uri: &str, cookie: Option<&str>, body: &str) -> Request<Body> {
    let mut builder = Request::post(uri).header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        builder = builder.header(COOKIE, c);
    }
    builder.body(Body::from(body.to_string())).expect("req")
}

fn extract_cookie_pair(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .trim()
        .to_string()
}

fn extract_csrf_token(html: &str) -> String {
    let marker = r#"name="csrf_token" value=""#;
    let start = html.find(marker).expect("csrf hidden input present") + marker.len();
    let rest = &html[start..];
    let end = rest.find('"').expect("closing quote");
    rest[..end].to_string()
}

async fn login_and_get_cookie_and_csrf(state: &AppState, password: &str) -> (String, String) {
    let login_resp = router(state.clone())
        .oneshot(form_post("/login", None, &format!("password={password}")))
        .await
        .expect("login");
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
    let set_cookie = login_resp.headers()[SET_COOKIE]
        .to_str()
        .expect("set-cookie");
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Path=/"));
    assert!(set_cookie.contains("Max-Age=3600"));
    let cookie = extract_cookie_pair(set_cookie);

    let status_resp = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("status");
    assert_eq!(status_resp.status(), StatusCode::OK);
    let html = body_string(status_resp).await;
    let csrf = extract_csrf_token(&html);
    (cookie, csrf)
}

#[tokio::test]
async fn admin_ui_fails_closed_when_password_is_not_configured() {
    let (state, _clock, _key, _dir) = make_state("disabled", None).await;

    for uri in ["/", "/login", "/pair", "/link"] {
        let resp = router(state.clone())
            .oneshot(Request::get(uri).body(Body::empty()).expect("req"))
            .await
            .expect("get");
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "GET {uri} must fail closed with 503"
        );
        assert!(resp.headers().get(SET_COOKIE).is_none());
        assert_eq!(resp.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(resp.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(resp.headers()[X_FRAME_OPTIONS], "DENY");
        assert!(resp.headers().get(CONTENT_SECURITY_POLICY).is_some());
    }

    for uri in ["/login", "/logout", "/pair", "/link", "/sync"] {
        let resp = router(state.clone())
            .oneshot(form_post(uri, None, "password=anything"))
            .await
            .expect("post");
        assert_eq!(
            resp.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "POST {uri} must fail closed with 503"
        );
        assert!(resp.headers().get(SET_COOKIE).is_none());
    }
}

#[tokio::test]
async fn login_session_expiry_tamper_open_redirect_and_logout() {
    let (state, clock, _key, _dir) = make_state("session", Some("household-secret")).await;

    // Unauthenticated GET redirects to /login (preserving safe next path).
    let r_root = router(state.clone())
        .oneshot(Request::get("/").body(Body::empty()).expect("req"))
        .await
        .expect("get /");
    assert_eq!(r_root.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_root.headers()[LOCATION], "/login");

    let r_pair = router(state.clone())
        .oneshot(Request::get("/pair").body(Body::empty()).expect("req"))
        .await
        .expect("get /pair");
    assert_eq!(r_pair.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_pair.headers()[LOCATION], "/login?next=/pair");

    // Unauthenticated POST returns 401 (never redirects).
    for uri in ["/logout", "/link", "/pair", "/sync"] {
        let r = router(state.clone())
            .oneshot(form_post(uri, None, "csrf_token=abc"))
            .await
            .expect("post");
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "POST {uri}");
    }

    // Wrong password returns 401 and does not reflect submitted secret.
    let bad_pw = "wrong-pw-unique-999";
    let r_bad = router(state.clone())
        .oneshot(form_post("/login", None, &format!("password={bad_pw}")))
        .await
        .expect("bad login");
    assert_eq!(r_bad.status(), StatusCode::UNAUTHORIZED);
    assert!(r_bad.headers().get(SET_COOKIE).is_none());
    let bad_html = body_string(r_bad).await;
    assert!(!bad_html.contains(bad_pw));

    // Open redirect attempt in `next` is ignored and lands on `/`.
    let r_open = router(state.clone())
        .oneshot(form_post(
            "/login",
            None,
            "password=household-secret&next=//evil.example/steal",
        ))
        .await
        .expect("login open redirect");
    assert_eq!(r_open.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_open.headers()[LOCATION], "/");

    // Valid safe `next=/pair` is honoured.
    let r_next = router(state.clone())
        .oneshot(form_post(
            "/login",
            None,
            "password=household-secret&next=/pair",
        ))
        .await
        .expect("login next=/pair");
    assert_eq!(r_next.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_next.headers()[LOCATION], "/pair");
    let cookie = extract_cookie_pair(r_next.headers()[SET_COOKIE].to_str().unwrap());

    // Tampered cookie is rejected.
    let tampered = format!("{cookie}X");
    let r_tamper = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &tampered)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("tamper");
    assert_eq!(r_tamper.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_tamper.headers()[LOCATION], "/login");

    // Fetch CSRF token from `/`, then verify logout clears the cookie.
    let status_html = body_string(
        router(state.clone())
            .oneshot(
                Request::get("/")
                    .header(COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("status"),
    )
    .await;
    let csrf = extract_csrf_token(&status_html);

    let r_logout = router(state.clone())
        .oneshot(form_post(
            "/logout",
            Some(&cookie),
            &format!("csrf_token={csrf}"),
        ))
        .await
        .expect("logout");
    assert_eq!(r_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_logout.headers()[LOCATION], "/login?msg=logged_out");
    let clear = r_logout.headers()[SET_COOKIE].to_str().unwrap();
    assert!(clear.contains(&format!("{SESSION_COOKIE_NAME}=;")));
    assert!(clear.contains("Max-Age=0"));

    // Session expires once clock advances past TTL (3600s).
    clock.advance_secs(3601);
    let r_exp = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("expired");
    assert_eq!(r_exp.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_exp.headers()[LOCATION], "/login");
}

#[tokio::test]
async fn login_rate_limiting_returns_429_and_recovers_after_window() {
    let (state, clock, _key, _dir) = make_state("ratelimit", Some("pw-ok")).await;
    let state = state.with_admin_login_limiter(AdminLoginRateLimiter::new(
        DEFAULT_MAX_LOGIN_FAILURES,
        60_000,
    ));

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
    let (state, _clock, key, _dir) = make_state("csrf", Some("pw-csrf")).await;
    let syncer = Arc::new(RecordingSyncer::immediate());
    let worker = SyncWorker::with_jitter(
        state.db.clone(),
        syncer.clone(),
        Duration::from_secs(600),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    let linker = Arc::new(FakeLinker::ok(state.db.clone(), key));
    let state = state
        .with_sync_worker(worker.clone())
        .with_account_linker(linker.clone());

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
async fn end_to_end_web_pairing_approval_and_tv_poll() {
    let (state, clock, key, _dir) = make_state("pair-web", Some("pw-pair")).await;
    let acct = state
        .db
        .upsert_google_account(
            &key,
            "family@example.com",
            &SecretText::new("master-tok"),
            "android-1",
        )
        .await
        .expect("acct");

    // 1. TV starts pairing.
    let start_resp = router(state.clone())
        .oneshot(
            Request::post("/v1/pair")
                .header(HOST, "192.168.1.42:8080")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("start");
    assert_eq!(start_resp.status(), StatusCode::OK);
    let start_json: Value = serde_json::from_str(&body_string(start_resp).await).expect("json");
    let user_code = start_json["user_code"].as_str().unwrap().to_string();
    let device_code = start_json["device_code"].as_str().unwrap().to_string();
    assert_eq!(start_json["verify_url"], "http://192.168.1.42:8080/pair");

    // 2. Admin signs in, opens `/pair?code=...`, and submits approval.
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-pair").await;
    let get_pair = router(state.clone())
        .oneshot(
            Request::get(format!("/pair?code={user_code}"))
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get pair");
    assert_eq!(get_pair.status(), StatusCode::OK);
    let pair_html = body_string(get_pair).await;
    assert!(pair_html.contains(&user_code));
    assert!(pair_html.contains("family@example.com"));

    // Bogus account_id is rejected cleanly with 400.
    let bad_acct = router(state.clone())
        .oneshot(form_post(
            "/pair",
            Some(&cookie),
            &format!("csrf_token={csrf}&user_code={user_code}&device_name=TV&account_id=9999"),
        ))
        .await
        .expect("bad acct");
    assert_eq!(bad_acct.status(), StatusCode::BAD_REQUEST);

    // Valid approval redirects to `/?msg=device_approved`.
    let approve = router(state.clone())
        .oneshot(form_post(
            "/pair",
            Some(&cookie),
            &format!(
                "csrf_token={csrf}&user_code={user_code}&device_name=Kitchen+TV&account_id={}",
                acct.id
            ),
        ))
        .await
        .expect("approve");
    assert_eq!(approve.status(), StatusCode::SEE_OTHER);
    assert_eq!(approve.headers()[LOCATION], "/?msg=device_approved");

    // Second approval attempt returns 409 Conflict.
    let dup = router(state.clone())
        .oneshot(form_post(
            "/pair",
            Some(&cookie),
            &format!(
                "csrf_token={csrf}&user_code={user_code}&device_name=Other+TV&account_id={}",
                acct.id
            ),
        ))
        .await
        .expect("dup approve");
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // 3. TV polls and receives its bearer token.
    clock.advance_secs(5);
    let poll = router(state.clone())
        .oneshot(
            Request::post("/v1/pair/poll")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(format!(r#"{{"device_code":"{device_code}"}}"#)))
                .expect("req"),
        )
        .await
        .expect("poll");
    assert_eq!(poll.status(), StatusCode::OK);
    let poll_json: Value = serde_json::from_str(&body_string(poll).await).expect("json");
    assert_eq!(poll_json["status"], "approved");
    assert_eq!(poll_json["device_name"], "Kitchen TV");
    assert!(poll_json["device_token"].as_str().unwrap().len() >= 32);
}

#[tokio::test]
async fn pair_approval_with_valid_csrf_is_not_blocked_by_origin_host_mismatch() {
    // Regression: an admin who reached the UI under a different name/port
    // than the browser-computed Origin (emulator verify URL `10.0.2.2`,
    // dotted/underscore LAN hostname, forwarded port) got
    // `403 Cross-origin request rejected.` on Approve TV despite a valid
    // session + CSRF token. The session-bound CSRF token is the gate for
    // authenticated POSTs; the Origin heuristic must not override it.
    let (state, _clock, _key, _dir) = make_state("pair-origin", Some("pw-origin")).await;
    let start_resp = router(state.clone())
        .oneshot(
            Request::post("/v1/pair")
                .header(HOST, "10.0.2.2:8080")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("start");
    assert_eq!(start_resp.status(), StatusCode::OK);
    let start_json: Value = serde_json::from_str(&body_string(start_resp).await).expect("json");
    let user_code = start_json["user_code"].as_str().unwrap().to_string();

    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-origin").await;
    let mismatched_post = |csrf_token: &str| {
        Request::post("/pair")
            .header(HOST, "192.168.1.42:8080")
            .header(ORIGIN, "http://10.0.2.2:8080")
            .header("sec-fetch-site", "cross-site")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(COOKIE, &cookie)
            .body(Body::from(format!(
                "csrf_token={csrf_token}&user_code={user_code}&device_name=Porch+TV"
            )))
            .expect("req")
    };

    // Wrong CSRF is still rejected (403) under the same mismatched headers.
    let bad_csrf = router(state.clone())
        .oneshot(mismatched_post("wrong"))
        .await
        .expect("bad csrf");
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    // Valid CSRF approves despite the Origin/Host mismatch + cross-site
    // fetch metadata that previously produced the reported 403.
    let approve = router(state)
        .oneshot(mismatched_post(&csrf))
        .await
        .expect("approve");
    assert_eq!(approve.status(), StatusCode::SEE_OTHER);
    assert_eq!(approve.headers()[LOCATION], "/?msg=device_approved");
}

#[tokio::test]
async fn web_google_link_triggers_sync_and_failures_never_reflect_oauth_token() {
    let (state, _clock, key, _dir) = make_state("link-web", Some("pw-link")).await;
    let syncer = Arc::new(RecordingSyncer::immediate());
    let worker = SyncWorker::with_jitter(
        state.db.clone(),
        syncer.clone(),
        Duration::from_secs(600),
        Arc::new(FixedJitter(Duration::ZERO)),
    );

    // Failing linker first: oauth_token must never appear in the HTML response.
    let failing_state = state
        .clone()
        .with_sync_worker(worker.clone())
        .with_account_linker(Arc::new(FakeLinker::failing(
            state.db.clone(),
            Arc::clone(&key),
            "BadAuthentication",
        )));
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
    let ok_linker = Arc::new(FakeLinker::ok(state.db.clone(), key));
    let ok_state = state
        .with_sync_worker(worker.clone())
        .with_account_linker(ok_linker);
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
async fn status_page_escapes_stored_xss_ignores_unknown_flash_and_triggers_sync() {
    let (state, clock, key, _dir) = make_state("xss-sync", Some("pw-xss")).await;
    let xss_payload = "<script>alert(1)</script>";
    let acct = state
        .db
        .upsert_google_account(
            &key,
            "user@example.com",
            &SecretText::new("master"),
            "android-1",
        )
        .await
        .expect("acct");
    state
        .db
        .set_sync_error(acct.id, &format!("boom {xss_payload}"))
        .await
        .expect("set error");
    state
        .db
        .create_device_direct(&format!("TV {xss_payload}"), &[acct.id], clock.now_ms())
        .await
        .expect("device");

    let gate = Arc::new(Notify::new());
    let syncer = Arc::new(RecordingSyncer::gated(gate.clone()));
    let worker = SyncWorker::with_jitter(
        state.db.clone(),
        syncer.clone(),
        Duration::from_secs(600),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    let state = state.with_sync_worker(worker.clone());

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
async fn serve_graceful_shutdown_flips_readiness_and_drains_sync_worker() {
    let (state, _clock, key, _dir) = make_state("serve-drain", Some("pw-drain")).await;
    let acct = state
        .db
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
        state.db.clone(),
        syncer.clone(),
        Duration::from_secs(600),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    worker.start_periodic();
    let state = state.with_sync_worker(worker.clone());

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

fn form_post_from(
    uri: &str,
    cookie: Option<&str>,
    body: &str,
    peer: SocketAddr,
    spoofed_xff: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::post(uri).header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        builder = builder.header(COOKIE, c);
    }
    if let Some(xff) = spoofed_xff {
        builder = builder.header("x-forwarded-for", xff);
    }
    let mut req = builder.body(Body::from(body.to_string())).expect("req");
    req.extensions_mut().insert(ConnectInfo(peer));
    req
}

#[tokio::test]
async fn logout_revokes_session_server_side_and_expired_logout_clears_cookie() {
    let (state, clock, _key, _dir) = make_state("logout-revoke", Some("pw-logout")).await;
    let (cookie_a, csrf_a) = login_and_get_cookie_and_csrf(&state, "pw-logout").await;
    let (cookie_b, csrf_b) = login_and_get_cookie_and_csrf(&state, "pw-logout").await;

    // Wrong CSRF on POST /logout returns 403 and does NOT revoke the session.
    let r_bad_csrf = router(state.clone())
        .oneshot(form_post("/logout", Some(&cookie_a), "csrf_token=wrong"))
        .await
        .expect("bad csrf");
    assert_eq!(r_bad_csrf.status(), StatusCode::FORBIDDEN);
    let r_still_valid = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &cookie_a)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("still valid");
    assert_eq!(r_still_valid.status(), StatusCode::OK);

    // Valid logout clears cookie and immediately revokes cookie_a server-side.
    let r_logout = router(state.clone())
        .oneshot(form_post(
            "/logout",
            Some(&cookie_a),
            &format!("csrf_token={csrf_a}"),
        ))
        .await
        .expect("logout a");
    assert_eq!(r_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_logout.headers()[LOCATION], "/login?msg=logged_out");
    let set_cookie = r_logout.headers()[SET_COOKIE].to_str().unwrap();
    assert!(set_cookie.contains(&format!("{SESSION_COOKIE_NAME}=;")));
    assert!(set_cookie.contains("Max-Age=0"));

    // Replaying the stolen/copied cookie_a BEFORE TTL expiry is rejected everywhere.
    let r_replay_get = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &cookie_a)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("replay get");
    assert_eq!(r_replay_get.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_replay_get.headers()[LOCATION], "/login");

    let r_replay_post = router(state.clone())
        .oneshot(form_post(
            "/sync",
            Some(&cookie_a),
            &format!("csrf_token={csrf_a}"),
        ))
        .await
        .expect("replay post");
    assert_eq!(r_replay_post.status(), StatusCode::UNAUTHORIZED);

    // Sibling session cookie_b remains active.
    let r_sibling = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &cookie_b)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("sibling ok");
    assert_eq!(r_sibling.status(), StatusCode::OK);

    // Double-clicking logout with already-revoked cookie_a clears cookie cleanly instead of 401.
    let r_double_logout = router(state.clone())
        .oneshot(form_post(
            "/logout",
            Some(&cookie_a),
            &format!("csrf_token={csrf_a}"),
        ))
        .await
        .expect("double logout");
    assert_eq!(r_double_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_double_logout.headers()[LOCATION], "/login?msg=logged_out");
    assert!(
        r_double_logout.headers()[SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );

    // Expire cookie_b, then POST /logout: must clear the stale cookie and redirect (not 401).
    clock.advance_secs(3601);
    let r_expired_logout = router(state.clone())
        .oneshot(form_post(
            "/logout",
            Some(&cookie_b),
            &format!("csrf_token={csrf_b}"),
        ))
        .await
        .expect("expired logout");
    assert_eq!(r_expired_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        r_expired_logout.headers()[LOCATION],
        "/login?msg=logged_out"
    );
    let expired_clear = r_expired_logout.headers()[SET_COOKIE].to_str().unwrap();
    assert!(expired_clear.contains(&format!("{SESSION_COOKIE_NAME}=;")));
    assert!(expired_clear.contains("Max-Age=0"));

    // Tampered cookie or missing cookie on POST /logout still returns 401.
    let tampered = format!("{cookie_b}X");
    let r_tampered = router(state)
        .oneshot(form_post(
            "/logout",
            Some(&tampered),
            &format!("csrf_token={csrf_b}"),
        ))
        .await
        .expect("tampered logout");
    assert_eq!(r_tampered.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_rate_limiter_isolates_peer_ips_enforces_global_backstop_and_blocks_xff_spoofing() {
    let (state, clock, _key, _dir) = make_state("login-ip-limit", Some("pw-ok")).await;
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
    let global_state =
        state.with_admin_login_limiter(AdminLoginRateLimiter::with_limits(2, 4, 60_000));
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
    let (state, _clock, _key, _dir) = make_state("login-concurrent", Some("pw-ok")).await;
    let state = state.with_admin_login_limiter(AdminLoginRateLimiter::with_limits(5, 30, 60_000));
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
async fn serve_populates_connect_info_for_per_ip_rate_limiting() {
    let (state, _clock, _key, _dir) = make_state("serve-connect-info", Some("pw-tcp")).await;
    let state = state.with_admin_login_limiter(AdminLoginRateLimiter::with_limits(2, 10, 60_000));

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

#[tokio::test]
async fn web_google_link_maps_sync_outcomes_to_accurate_flash() {
    // 1. No sync_worker configured -> redirects to account_linked_no_sync (warning banner).
    let (base_state, _clock, key, _dir) = make_state("link-flash", Some("pw-flash")).await;
    let linker = Arc::new(FakeLinker::ok(base_state.db.clone(), Arc::clone(&key)));
    let no_worker_state = base_state.clone().with_account_linker(linker.clone());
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
        base_state.db.clone(),
        syncer.clone(),
        Duration::from_secs(600),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    let acct = base_state
        .db
        .list_accounts()
        .await
        .expect("accounts")
        .into_iter()
        .next()
        .expect("linked account");
    let started = syncer.started.notified();
    worker.trigger_account(acct.id).await.expect("start sync");
    started.await;

    let queued_state = base_state
        .clone()
        .with_sync_worker(worker.clone())
        .with_account_linker(linker.clone());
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

fn assert_web_security_headers(resp: &axum::response::Response) {
    assert_eq!(resp.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(resp.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(resp.headers()[X_FRAME_OPTIONS], "DENY");
    assert_eq!(resp.headers()[REFERRER_POLICY], "no-referrer");
    assert!(
        resp.headers()
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("frame-ancestors 'none'")),
        "missing strict CSP header"
    );
}

#[tokio::test]
async fn multi_cookie_stale_prefix_does_not_shadow_valid_session_or_logout() {
    let (state, clock, _key, _dir) = make_state("multi-cookie", Some("pw-multi")).await;
    let (valid_cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-multi").await;
    let shadowed = format!("{SESSION_COOKIE_NAME}=stale-subpath-token; {valid_cookie}");

    // 1. GET / succeeds instead of redirecting into a /login loop.
    let status_resp = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &shadowed)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("status");
    assert_eq!(status_resp.status(), StatusCode::OK);

    // 2. GET /login recognizes the valid session and redirects to `/`.
    let login_resp = router(state.clone())
        .oneshot(
            Request::get("/login")
                .header(COOKIE, &shadowed)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("login");
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(login_resp.headers()[LOCATION], "/");

    // 3. POST /logout finds the valid session, revokes it, and clears the cookie.
    let logout_resp = router(state.clone())
        .oneshot(form_post(
            "/logout",
            Some(&shadowed),
            &format!("csrf_token={csrf}"),
        ))
        .await
        .expect("logout");
    assert_eq!(logout_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(logout_resp.headers()[LOCATION], "/login?msg=logged_out");
    assert!(
        logout_resp.headers()[SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );

    // After logout, the valid cookie is revoked; even when preceded by garbage,
    // POST /logout falls back to Revoked and clears the cookie cleanly.
    let after_resp = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &valid_cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("after logout");
    assert_eq!(after_resp.status(), StatusCode::SEE_OTHER);

    let fallback_logout = router(state.clone())
        .oneshot(form_post(
            "/logout",
            Some(&format!("{SESSION_COOKIE_NAME}=garbage; {valid_cookie}")),
            "",
        ))
        .await
        .expect("fallback logout");
    assert_eq!(fallback_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(fallback_logout.headers()[LOCATION], "/login?msg=logged_out");

    // Also check expired fallback when preceded by garbage.
    let (exp_cookie, _) = login_and_get_cookie_and_csrf(&state, "pw-multi").await;
    clock.advance_secs(3601);
    let exp_logout = router(state)
        .oneshot(form_post(
            "/logout",
            Some(&format!("{SESSION_COOKIE_NAME}=garbage; {exp_cookie}")),
            "",
        ))
        .await
        .expect("expired logout");
    assert_eq!(exp_logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(exp_logout.headers()[LOCATION], "/login?msg=logged_out");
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

#[tokio::test]
async fn post_sync_full_mode_transitions_account_to_needs_resync_and_rejects_invalid_mode() {
    use lumen_tv::db::sync::{SyncGenerationOp, SyncState};

    let (mut state, _clock, key, _dir) = make_state("web-full-resync", Some("pw-resync")).await;
    let account_id = state
        .db
        .upsert_google_account(
            &key,
            "resync@example.com",
            &SecretText::new("master-tok"),
            "android-1",
        )
        .await
        .expect("seed account")
        .id;
    let initial = state.db.load_sync_cursor(account_id).await.expect("cursor");
    state
        .db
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
    let worker = SyncWorker::new(state.db.clone(), syncer, Duration::from_secs(3600));
    state = state.with_sync_worker(worker.clone());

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
        state.db.load_sync_state(account_id).await.expect("state"),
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
        state.db.load_sync_state(account_id).await.expect("state"),
        SyncState::NeedsResync
    );

    gate.notify_waiters();
    worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(5))
        .await;
}

#[tokio::test]
async fn web_device_accounts_management_and_csrf_guards() {
    use axum::http::header::AUTHORIZATION;

    let (state, clock, key, _dir) = make_state("device-accts", Some("pw-dev")).await;
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-dev").await;

    // Pair a TV BEFORE linking any Google account (0 accounts).
    let (device, tv_token) = state
        .db
        .create_device_direct("Kitchen TV", &[], clock.now_ms())
        .await
        .expect("create tv");

    // Status page renders the stranded TV with "no accounts" badge and manage/revoke actions.
    let status_resp = router(state.clone())
        .oneshot(
            Request::get("/")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("status");
    assert_eq!(status_resp.status(), StatusCode::OK);
    let status_html = body_string(status_resp).await;
    assert!(status_html.contains("no accounts"));
    assert!(status_html.contains(&format!("/devices/{}/accounts", device.id)));
    assert!(status_html.contains(&format!("/devices/{}/revoke", device.id)));

    // Link two accounts afterwards.
    let acct1 = state
        .db
        .upsert_google_account(&key, "alice@example.com", &SecretText::new("m1"), "a1")
        .await
        .expect("acct1");
    let acct2 = state
        .db
        .upsert_google_account(&key, "bob@example.com", &SecretText::new("m2"), "a2")
        .await
        .expect("acct2");

    // GET /devices/{id}/accounts lists both accounts.
    let page = router(state.clone())
        .oneshot(
            Request::get(format!("/devices/{}/accounts", device.id))
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get device accounts");
    assert_eq!(page.status(), StatusCode::OK);
    assert_web_security_headers(&page);
    let html = body_string(page).await;
    assert!(html.contains("Kitchen TV"));
    assert!(html.contains("alice@example.com"));
    assert!(html.contains("bob@example.com"));

    // POST without valid CSRF is rejected with 403.
    let bad_csrf = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/accounts", device.id),
            Some(&cookie),
            &format!("csrf_token=wrong&account_id={}", acct1.id),
        ))
        .await
        .expect("bad csrf");
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);
    assert!(
        state
            .db
            .device_accounts(device.id)
            .await
            .expect("accts")
            .is_empty()
    );

    // POST with unknown account_id is rejected with 400.
    let unknown = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/accounts", device.id),
            Some(&cookie),
            &format!("csrf_token={csrf}&account_id=999999"),
        ))
        .await
        .expect("unknown acct");
    assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);

    // POST attaching acct1 succeeds and immediately reflects in TV `/v1/me`.
    let attach = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/accounts", device.id),
            Some(&cookie),
            &format!("csrf_token={csrf}&account_id={}", acct1.id),
        ))
        .await
        .expect("attach");
    assert_eq!(attach.status(), StatusCode::SEE_OTHER);
    assert_eq!(attach.headers()[LOCATION], "/?msg=device_accounts_updated");

    let me = router(state.clone())
        .oneshot(
            Request::get("/v1/me")
                .header(AUTHORIZATION, format!("Bearer {}", tv_token.expose()))
                .body(Body::empty())
                .expect("me req"),
        )
        .await
        .expect("me");
    assert_eq!(me.status(), StatusCode::OK);
    let me_json: Value = serde_json::from_str(&body_string(me).await).expect("json");
    assert_eq!(me_json["accounts"].as_array().unwrap().len(), 1);
    assert_eq!(me_json["accounts"][0]["email"], "alice@example.com");

    // POST replacing acct1 with acct2 updates atomically.
    let replace = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/accounts", device.id),
            Some(&cookie),
            &format!("csrf_token={csrf}&account_id={}", acct2.id),
        ))
        .await
        .expect("replace");
    assert_eq!(replace.status(), StatusCode::SEE_OTHER);
    let linked: Vec<i64> = state
        .db
        .device_accounts(device.id)
        .await
        .expect("linked")
        .into_iter()
        .map(|a| a.id)
        .collect();
    assert_eq!(linked, vec![acct2.id]);

    // POST with no account_id clears linked accounts back to 0.
    let clear = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/accounts", device.id),
            Some(&cookie),
            &format!("csrf_token={csrf}"),
        ))
        .await
        .expect("clear");
    assert_eq!(clear.status(), StatusCode::SEE_OTHER);
    assert!(
        state
            .db
            .device_accounts(device.id)
            .await
            .expect("cleared")
            .is_empty()
    );
}

#[tokio::test]
async fn web_link_checkbox_grants_existing_paired_tvs_access() {
    let (state, clock, key, _dir) = make_state("link-all-tvs", Some("pw-link")).await;
    let linker = Arc::new(FakeLinker::ok(state.db.clone(), Arc::clone(&key)));
    let state = state.with_account_linker(linker);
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
async fn web_device_revoke_invalidates_tv_bearer_token_immediately() {
    use axum::http::header::AUTHORIZATION;

    let (state, clock, _key, _dir) = make_state("device-revoke", Some("pw-rev")).await;
    let (cookie, csrf) = login_and_get_cookie_and_csrf(&state, "pw-rev").await;
    let (tv, tv_token) = state
        .db
        .create_device_direct("Patio TV", &[], clock.now_ms())
        .await
        .expect("create tv");

    // Token works before revocation.
    let before = router(state.clone())
        .oneshot(
            Request::get("/v1/me")
                .header(AUTHORIZATION, format!("Bearer {}", tv_token.expose()))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("before");
    assert_eq!(before.status(), StatusCode::OK);

    // Bad CSRF does not revoke.
    let bad = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/revoke", tv.id),
            Some(&cookie),
            "csrf_token=invalid",
        ))
        .await
        .expect("bad csrf");
    assert_eq!(bad.status(), StatusCode::FORBIDDEN);

    // Valid CSRF revokes and redirects.
    let revoked = router(state.clone())
        .oneshot(form_post(
            &format!("/devices/{}/revoke", tv.id),
            Some(&cookie),
            &format!("csrf_token={csrf}"),
        ))
        .await
        .expect("revoke");
    assert_eq!(revoked.status(), StatusCode::SEE_OTHER);
    assert_eq!(revoked.headers()[LOCATION], "/?msg=device_revoked");

    // Bearer token is immediately rejected with 401.
    let after = router(state.clone())
        .oneshot(
            Request::get("/v1/me")
                .header(AUTHORIZATION, format!("Bearer {}", tv_token.expose()))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("after");
    assert_eq!(after.status(), StatusCode::UNAUTHORIZED);

    // Revoking again returns 404.
    let second = router(state)
        .oneshot(form_post(
            &format!("/devices/{}/revoke", tv.id),
            Some(&cookie),
            &format!("csrf_token={csrf}"),
        ))
        .await
        .expect("second");
    assert_eq!(second.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn web_account_unlink_deletes_rows_clears_auth_and_reaps_cache_files() {
    use lumen_tv::providers::google::GoogleAuthCache;
    use lumen_tv::providers::google::auth::GoogleAuth;
    use lumen_tv::providers::google::sync::AccountCredentials;

    let (mut state, clock, key, dir) = make_state("acct-unlink", Some("pw-un")).await;
    let auth_cache = Arc::new(GoogleAuthCache::new(
        state.db.clone(),
        Arc::clone(&key),
        GoogleAuth::new().expect("auth"),
    ));
    let syncer = Arc::new(RecordingSyncer::immediate());
    let worker = SyncWorker::with_jitter(
        state.db.clone(),
        syncer,
        Duration::from_secs(3600),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    state = state
        .with_auth_cache(Arc::clone(&auth_cache))
        .with_sync_worker(worker.clone());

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
