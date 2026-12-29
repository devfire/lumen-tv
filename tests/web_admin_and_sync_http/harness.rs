use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, REFERRER_POLICY, SET_COOKIE,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{Request, StatusCode};
use lumen_tv::cache::PassThroughCache;
use lumen_tv::config::CacheConfig;
use lumen_tv::crypto::{MasterKey, SecretText};
use lumen_tv::db::Db;
use lumen_tv::db::accounts::Account;
use lumen_tv::http::web::{AccountLinker, AdminAuth};
use lumen_tv::http::{AppState, AppStateBuilder, router};
use lumen_tv::providers::error::{LinkError, SyncResult};
use lumen_tv::providers::model::SyncReport;
use lumen_tv::providers::{FetchMeta, ImageOrigin, MediaRef, OriginError, SizeBucket};
use lumen_tv::sync_worker::AccountSyncer;
use tokio::io::AsyncWrite;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use crate::common::{ManualClock, TestDir};

pub(crate) struct UnusedOrigin;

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

pub(crate) struct FakeLinker {
    db: Db,
    key: Arc<MasterKey>,
    fail_with: Mutex<Option<String>>,
    pub(crate) calls: AtomicUsize,
}

impl FakeLinker {
    pub(crate) fn ok(db: Db, key: Arc<MasterKey>) -> Self {
        Self {
            db,
            key,
            fail_with: Mutex::new(None),
            calls: AtomicUsize::new(0),
        }
    }

    pub(crate) fn failing(db: Db, key: Arc<MasterKey>, msg: &str) -> Self {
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
    async fn link_google(&self, oauth_token: &SecretText) -> Result<Account, LinkError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(msg) = self.fail_with.lock().unwrap().clone() {
            return Err(LinkError::Upstream(msg));
        }
        self.db
            .upsert_google_account(
                &self.key,
                "linked@example.com",
                &SecretText::new(format!("master-from-{}", oauth_token.expose())),
                "android-web-1",
            )
            .await
            .map_err(Into::into)
    }

    async fn link_amazon(
        &self,
        email: &str,
        cookies: &SecretText,
        _tld: Option<&str>,
    ) -> Result<Account, LinkError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(msg) = self.fail_with.lock().unwrap().clone() {
            return Err(LinkError::Upstream(msg));
        }
        self.db
            .upsert_amazon_account(&self.key, email, cookies)
            .await
            .map_err(Into::into)
    }
}

pub(crate) struct RecordingSyncer {
    calls: Mutex<Vec<i64>>,
    pub(crate) notify: Notify,
    gate: Option<Arc<Notify>>,
    pub(crate) started: Notify,
}

impl RecordingSyncer {
    pub(crate) fn immediate() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            notify: Notify::new(),
            gate: None,
            started: Notify::new(),
        }
    }

    pub(crate) fn gated(gate: Arc<Notify>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            notify: Notify::new(),
            gate: Some(gate),
            started: Notify::new(),
        }
    }

    pub(crate) fn calls(&self) -> Vec<i64> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl AccountSyncer for RecordingSyncer {
    async fn sync_account(
        &self,
        account_id: i64,
        cancel: CancellationToken,
    ) -> SyncResult<SyncReport> {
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

pub(crate) async fn make_state(
    label: &str,
    admin_password: Option<&str>,
) -> (AppState, Arc<ManualClock>, Arc<MasterKey>, TestDir) {
    let (builder, clock, key, dir) = make_builder(label, admin_password).await;
    (builder.build(), clock, key, dir)
}

/// Like [`make_state`], for tests that add collaborators before building.
pub(crate) async fn make_builder(
    label: &str,
    admin_password: Option<&str>,
) -> (AppStateBuilder, Arc<ManualClock>, Arc<MasterKey>, TestDir) {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let dir = TestDir::new(label);
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let key = Arc::new(MasterKey::generate().expect("key"));
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        Arc::new(UnusedOrigin),
        dir.path().to_path_buf(),
        CacheConfig::default(),
        clock.clone(),
    )
    .expect("cache lock");
    let mut builder = AppState::builder(db, cache);
    if let Some(pw) = admin_password {
        builder = builder.with_admin_auth(
            AdminAuth::from_master_key(&key, SecretText::new(pw))
                .expect("auth")
                .with_session_ttl(3600),
        );
    }
    (builder, clock, key, dir)
}

pub(crate) async fn body_string(resp: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("read body");
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

pub(crate) fn form_post(uri: &str, cookie: Option<&str>, body: &str) -> Request<Body> {
    let mut builder = Request::post(uri).header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        builder = builder.header(COOKIE, c);
    }
    builder.body(Body::from(body.to_string())).expect("req")
}

pub(crate) fn form_post_from(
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

pub(crate) fn extract_cookie_pair(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .trim()
        .to_string()
}

pub(crate) fn extract_csrf_token(html: &str) -> String {
    let marker = r#"name="csrf_token" value=""#;
    let start = html.find(marker).expect("csrf hidden input present") + marker.len();
    let rest = &html[start..];
    let end = rest.find('"').expect("closing quote");
    rest[..end].to_string()
}

pub(crate) async fn login_and_get_cookie_and_csrf(
    state: &AppState,
    password: &str,
) -> (String, String) {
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

pub(crate) fn assert_web_security_headers(resp: &axum::response::Response) {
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
