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

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST, LOCATION, RETRY_AFTER,
    SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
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
            deletions: 0,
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
        .oneshot(form_post("/logout", Some(&cookie), &format!("csrf_token={csrf}")))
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
        assert_eq!(r_missing.status(), StatusCode::FORBIDDEN, "missing on {uri}");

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
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "unknown field on {uri}");
    }

    // Body one byte over MAX_WEB_FORM_BYTES -> 413 Payload Too Large.
    let huge = format!("csrf_token={csrf}&oauth_token={}", "a".repeat(MAX_WEB_FORM_BYTES));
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
        .create_device_direct(
            &format!("TV {xss_payload}"),
            &[acct.id],
            clock.now_ms(),
        )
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
    assert!(!html.contains(xss_payload), "live <script> tag must never appear");
    assert!(!html.contains("alert(2)"), "unknown flash query must be ignored");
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
    let report = server_handle
        .await
        .expect("join server")
        .expect("serve ok");
    assert!(!report.is_truncated());
    assert!(report.sync.completed >= 2, "scheduler + account sync drained");
    assert_eq!(report.sync.panicked, 0);
}
