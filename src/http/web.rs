//! Household Web Admin UI (Askama HTML, signed expiring session cookies,
//! constant-time password verification, CSRF protection, and login rate
//! limiting).
//!
//! Security model (PLAN.md §Auth model #5):
//! - Fail-closed when `LUMEN_ADMIN_PASSWORD` is unset: every admin route
//!   returns `503 Service Unavailable` and no session can be created or verified.
//! - Password comparison uses keyed fixed-length HMAC-SHA256 verification so
//!   even password length is not leaked by timing.
//! - Session cookie `lumen_session` is `HttpOnly; SameSite=Lax; Path=/`
//!   (plain-HTTP trusted LAN threat model; `Secure` is intentionally omitted
//!   so LAN browsers send it over `http://`), HMAC-SHA256 signed with a subkey
//!   derived from `MasterKey` + `sha256(admin_password)` (rotating the admin
//!   password immediately invalidates all sessions).
//! - Every mutating `POST` (`/logout`, `/link`, `/pair`, `/sync`) requires a
//!   valid `AdminSession` AND a constant-time-verified `csrf_token` bound to
//!   that session.
//! - Askama auto-escapes all HTML output (`|safe` is never used), responses
//!   carry strict CSP (`default-src 'none'; style-src 'unsafe-inline';
//!   form-action 'self'; frame-ancestors 'none'; base-uri 'none'`),
//!   `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and
//!   `Cache-Control: no-store`.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

use askama::Template;
use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Query, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, REFERRER_POLICY,
    RETRY_AFTER, SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use crate::crypto::{HmacKey, MasterKey, SecretText, random_token, sha256_hex};
use crate::db::Db;
use crate::db::accounts::{Account, AccountStatus};
use crate::error::{AppError, AppResult};
use crate::providers::google::auth::GoogleAuth;
use crate::providers::google::{GoogleImageOrigin, link_google_account};
use crate::sync_worker::TriggerOutcome;

use super::AppState;

/// Session cookie name.
pub const SESSION_COOKIE_NAME: &str = "lumen_session";
/// Default admin session lifetime: 12 hours.
pub const DEFAULT_SESSION_TTL_SECS: u64 = 12 * 3600;
/// Maximum form POST body accepted by admin web routes (16 KiB).
pub const MAX_WEB_FORM_BYTES: usize = 16 * 1024;
/// Maximum number of `key=value` form fields parsed per POST.
const MAX_FORM_FIELDS: usize = 64;
/// Maximum length accepted for a session cookie value before verification.
const MAX_SESSION_COOKIE_LEN: usize = 256;
/// Maximum tolerated forward clock skew for session `iat` (seconds).
const MAX_CLOCK_SKEW_SECS: i64 = 60;
/// Default login rate limiter: 5 failed attempts per 60 seconds.
pub const DEFAULT_MAX_LOGIN_FAILURES: usize = 5;
pub const DEFAULT_LOGIN_WINDOW_MS: i64 = 60_000;
const SESSION_VERSION: &str = "v1";
const CSP_HEADER_VALUE: &str =
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Consumer-owned port for linking a Google account via an `oauth_token`
/// cookie (`rust-advanced-patterns` #15). Allows HTTP tests to inject a fake.
#[async_trait]
pub trait AccountLinker: Send + Sync {
    async fn link_google(&self, oauth_token: &SecretText) -> AppResult<Account>;
}

/// Production [`AccountLinker`] backed by [`GoogleAuth`] and [`Db`].
pub struct GoogleAccountLinker {
    db: Db,
    master_key: Arc<MasterKey>,
    auth: GoogleAuth,
    image_origin: Option<Arc<GoogleImageOrigin>>,
}

impl GoogleAccountLinker {
    pub fn new(
        db: Db,
        master_key: Arc<MasterKey>,
        auth: GoogleAuth,
        image_origin: Option<Arc<GoogleImageOrigin>>,
    ) -> Self {
        Self {
            db,
            master_key,
            auth,
            image_origin,
        }
    }
}

#[async_trait]
impl AccountLinker for GoogleAccountLinker {
    async fn link_google(&self, oauth_token: &SecretText) -> AppResult<Account> {
        let account =
            link_google_account(&self.db, &self.master_key, &self.auth, oauth_token).await?;
        if let Some(origin) = &self.image_origin {
            origin.invalidate_account(account.id);
        }
        Ok(account)
    }
}

/// Admin authentication and signed session cookie manager.
#[derive(Clone)]
pub struct AdminAuth {
    password: SecretText,
    signing_key: Arc<HmacKey>,
    session_ttl_secs: u64,
}

impl fmt::Debug for AdminAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            password,
            signing_key,
            session_ttl_secs,
        } = self;
        f.debug_struct("AdminAuth")
            .field("password", password)
            .field("signing_key", signing_key)
            .field("session_ttl_secs", session_ttl_secs)
            .finish()
    }
}

/// Freshly signed session cookie ready for `Set-Cookie`.
pub struct IssuedSession {
    pub cookie_value: SecretText,
    pub csrf_token: SecretText,
    pub max_age_secs: u64,
}

impl fmt::Debug for IssuedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            cookie_value,
            csrf_token,
            max_age_secs,
        } = self;
        f.debug_struct("IssuedSession")
            .field("cookie_value", cookie_value)
            .field("csrf_token", csrf_token)
            .field("max_age_secs", max_age_secs)
            .finish()
    }
}

/// Authenticated admin session extracted from a signed, unexpired
/// `lumen_session` cookie.
#[derive(Clone)]
pub struct AdminSession {
    pub issued_at: i64,
    pub expires_at: i64,
    csrf_token: SecretText,
}

impl fmt::Debug for AdminSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            issued_at,
            expires_at,
            csrf_token,
        } = self;
        f.debug_struct("AdminSession")
            .field("issued_at", issued_at)
            .field("expires_at", expires_at)
            .field("csrf_token", csrf_token)
            .finish()
    }
}

impl AdminSession {
    pub fn csrf_token(&self) -> &str {
        self.csrf_token.expose()
    }

    /// Constant-time verification of a submitted form `csrf_token`.
    pub fn verify_csrf(&self, submitted: Option<&SecretText>) -> bool {
        let Some(tok) = submitted else {
            return false;
        };
        if tok.is_empty() {
            return false;
        }
        self.csrf_token.ct_eq(tok)
    }
}

impl AdminAuth {
    /// Derive a domain-separated session signing key from `master_key` and
    /// `password` so rotating `LUMEN_ADMIN_PASSWORD` invalidates all prior
    /// sessions immediately.
    pub fn from_master_key(master_key: &MasterKey, password: SecretText) -> Self {
        let pw_hash = sha256_hex(password.expose().as_bytes());
        let context = format!("lumen-tv:admin-session:v1|{pw_hash}");
        let signing_key = master_key.derive_hmac_key(context.as_bytes());
        Self {
            password,
            signing_key: Arc::new(signing_key),
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
        }
    }

    pub fn with_session_ttl(mut self, ttl_secs: u64) -> Self {
        self.session_ttl_secs = ttl_secs.max(1);
        self
    }

    /// Constant-time password verification via keyed fixed-length HMAC digests.
    pub fn verify_password(&self, candidate: &SecretText) -> bool {
        if candidate.is_empty() || self.password.is_empty() {
            return false;
        }
        self.signing_key.verify_secret_text(candidate, &self.password)
    }

    /// Mint a signed, expiring session cookie with a fresh 256-bit CSRF token.
    pub fn issue_session(&self, now_secs: i64) -> AppResult<IssuedSession> {
        let csrf_raw = random_token(32)?;
        let ttl = i64::try_from(self.session_ttl_secs).unwrap_or(i64::MAX);
        let exp = now_secs.saturating_add(ttl);
        let payload = format!("{SESSION_VERSION}.{now_secs}.{exp}.{csrf_raw}");
        let tag = self.signing_key.sign(payload.as_bytes())?;
        let tag_b64 = URL_SAFE_NO_PAD.encode(tag);
        let cookie_value = format!("{payload}.{tag_b64}");
        Ok(IssuedSession {
            cookie_value: SecretText::new(cookie_value),
            csrf_token: SecretText::new(csrf_raw),
            max_age_secs: self.session_ttl_secs,
        })
    }

    /// Verify a `lumen_session` cookie value in constant time and check its
    /// expiry against `now_secs`.
    pub fn verify_session(&self, raw_cookie: &str, now_secs: i64) -> Option<AdminSession> {
        if raw_cookie.is_empty() || raw_cookie.len() > MAX_SESSION_COOKIE_LEN {
            return None;
        }
        let (payload, tag_b64) = raw_cookie.rsplit_once('.')?;
        let tag = URL_SAFE_NO_PAD.decode(tag_b64).ok()?;
        if tag.len() != 32 {
            return None;
        }
        // Verify MAC before trusting or parsing any payload field.
        if !self.signing_key.verify(payload.as_bytes(), &tag) {
            return None;
        }
        let mut parts = payload.split('.');
        let version = parts.next()?;
        let iat_str = parts.next()?;
        let exp_str = parts.next()?;
        let csrf = parts.next()?;
        if parts.next().is_some() || version != SESSION_VERSION {
            return None;
        }
        let issued_at: i64 = iat_str.parse().ok()?;
        let expires_at: i64 = exp_str.parse().ok()?;
        if issued_at > now_secs.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return None;
        }
        if expires_at <= issued_at || now_secs >= expires_at {
            return None;
        }
        if csrf.len() < 32
            || csrf.len() > 128
            || !csrf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        Some(AdminSession {
            issued_at,
            expires_at,
            csrf_token: SecretText::new(csrf),
        })
    }
}

/// Bounded sliding-window login rate limiter backed by the shared [`Clock`].
/// Global across clients so spoofed `X-Forwarded-For` headers cannot bypass it.
#[derive(Clone)]
pub struct AdminLoginRateLimiter {
    failures: Arc<Mutex<VecDeque<i64>>>,
    max_failures: usize,
    window_ms: i64,
}

impl Default for AdminLoginRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_LOGIN_FAILURES, DEFAULT_LOGIN_WINDOW_MS)
    }
}

impl AdminLoginRateLimiter {
    pub fn new(max_failures: usize, window_ms: i64) -> Self {
        Self {
            failures: Arc::new(Mutex::new(VecDeque::new())),
            max_failures: max_failures.max(1),
            window_ms: window_ms.max(1000),
        }
    }

    pub fn check(&self, now_ms: i64) -> Result<(), u64> {
        let Ok(mut q) = self.failures.lock() else {
            return Err(60);
        };
        prune_window(&mut q, now_ms, self.window_ms);
        if q.len() >= self.max_failures {
            let oldest = q.front().copied().unwrap_or(now_ms);
            let wait_ms = oldest.saturating_add(self.window_ms).saturating_sub(now_ms);
            return Err(ceil_secs(wait_ms).max(1));
        }
        Ok(())
    }

    pub fn record_failure(&self, now_ms: i64) {
        if let Ok(mut q) = self.failures.lock() {
            prune_window(&mut q, now_ms, self.window_ms);
            if q.len() < self.max_failures.saturating_mul(2) {
                q.push_back(now_ms);
            }
        }
    }

    pub fn record_success(&self) {
        if let Ok(mut q) = self.failures.lock() {
            q.clear();
        }
    }
}

fn prune_window(q: &mut VecDeque<i64>, now_ms: i64, window_ms: i64) {
    let cutoff = now_ms.saturating_sub(window_ms);
    while let Some(&front) = q.front() {
        if front <= cutoff {
            q.pop_front();
        } else {
            break;
        }
    }
}

fn ceil_secs(ms: i64) -> u64 {
    u64::try_from(ms.max(0)).unwrap_or(0).div_ceil(1000)
}

fn now_secs(state: &AppState) -> i64 {
    state.clock.now_ms() / 1000
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<&str> {
    for val in headers.get_all(COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let pair = pair.trim();
            if let Some((name, value)) = pair.split_once('=')
                && name.trim() == SESSION_COOKIE_NAME
            {
                return Some(value.trim());
            }
        }
    }
    None
}

/// Closed allowlist of post-login redirect targets (prevents open redirects).
fn sanitize_next_path(raw: Option<&str>) -> Option<&'static str> {
    match raw.map(str::trim) {
        Some("/") => Some("/"),
        Some("/pair") => Some("/pair"),
        Some("/link") => Some("/link"),
        _ => None,
    }
}

/// Closed allowlist of flash notice keys (prevents reflecting untrusted query
/// strings into admin HTML).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlashKind {
    Ok,
    Warn,
}

fn flash_message(code: Option<&str>) -> Option<(FlashKind, &'static str)> {
    match code? {
        "logged_out" => Some((FlashKind::Ok, "Signed out.")),
        "account_linked" => Some((
            FlashKind::Ok,
            "Google account linked and background sync triggered.",
        )),
        "device_approved" => Some((
            FlashKind::Ok,
            "TV approved. It will finish pairing on its next poll.",
        )),
        "sync_started" => Some((FlashKind::Ok, "Background library sync started.")),
        "sync_already_running" => Some((FlashKind::Warn, "Sync is already running.")),
        "sync_skipped_relink" => Some((
            FlashKind::Warn,
            "Account needs relinking before sync can run.",
        )),
        "sync_busy" => Some((
            FlashKind::Warn,
            "Sync worker is busy; try again shortly.",
        )),
        "sync_unavailable" => Some((
            FlashKind::Warn,
            "Background sync worker is not active on this server.",
        )),
        "sync_shutting_down" => Some((FlashKind::Warn, "Server is shutting down.")),
        _ => None,
    }
}

impl FromRequestParts<AppState> for AdminSession {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Some(admin_auth) = &state.admin_auth else {
            return Err(render_disabled());
        };
        if let Some(cookie) = extract_session_cookie(&parts.headers)
            && let Some(session) = admin_auth.verify_session(cookie, now_secs(state))
        {
            return Ok(session);
        }

        if parts.method == Method::GET || parts.method == Method::HEAD {
            let location = match sanitize_next_path(Some(parts.uri.path())) {
                Some("/") | None => "/login".to_string(),
                Some(path) => format!("/login?next={path}"),
            };
            Err(redirect_see_other(&location))
        } else {
            Err(plain_error(
                StatusCode::UNAUTHORIZED,
                "Admin session required; please sign in.",
            ))
        }
    }
}

/// Build the sub-router containing all web admin pages and POST handlers,
/// bounded by [`MAX_WEB_FORM_BYTES`].
pub fn web_router() -> Router<AppState> {
    Router::new()
        .route("/", get(get_status))
        .route("/login", get(get_login).post(post_login))
        .route("/logout", post(post_logout))
        .route("/link", get(get_link).post(post_link))
        .route("/pair", get(get_pair).post(post_pair))
        .route("/sync", post(post_sync))
        .layer(DefaultBodyLimit::max(MAX_WEB_FORM_BYTES))
}

// --- Templates ---

#[derive(Template)]
#[template(path = "disabled.html")]
struct DisabledTemplate;

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate<'a> {
    notice: Option<&'a str>,
    error: Option<&'a str>,
    next_path: Option<&'a str>,
}

struct AccountView {
    id: i64,
    email: String,
    provider: &'static str,
    status_label: &'static str,
    status_class: &'static str,
    sync_status: String,
    item_count: i64,
    last_sync_label: Option<String>,
    last_error: Option<String>,
}

struct DeviceView {
    id: i64,
    name: String,
    account_count: i64,
    last_seen_label: Option<String>,
}

#[derive(Template)]
#[template(path = "status.html")]
struct StatusTemplate<'a> {
    csrf_token: &'a str,
    notice: Option<&'a str>,
    warning: Option<&'a str>,
    total_media_items: i64,
    cache_entries: i64,
    cache_size_human: String,
    sync_available: bool,
    accounts: Vec<AccountView>,
    devices: Vec<DeviceView>,
}

#[derive(Template)]
#[template(path = "link.html")]
struct LinkTemplate<'a> {
    csrf_token: &'a str,
    error: Option<&'a str>,
    linker_available: bool,
}

struct PairAccountOption {
    id: i64,
    email: String,
    provider: &'static str,
}

#[derive(Template)]
#[template(path = "pair.html")]
struct PairTemplate<'a> {
    csrf_token: &'a str,
    error: Option<&'a str>,
    prefill_code: String,
    device_name: String,
    accounts: Vec<PairAccountOption>,
}

// --- Query structs ---

#[derive(Debug, Default, Deserialize)]
struct LoginQuery {
    next: Option<String>,
    msg: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct StatusQuery {
    msg: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PairQuery {
    code: Option<String>,
}

// --- Handlers ---

async fn get_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    let Some(admin_auth) = &state.admin_auth else {
        return render_disabled();
    };
    let next_path = sanitize_next_path(query.next.as_deref());
    if let Some(cookie) = extract_session_cookie(&headers)
        && admin_auth
            .verify_session(cookie, now_secs(&state))
            .is_some()
    {
        return redirect_see_other(next_path.unwrap_or("/"));
    }
    let notice = match flash_message(query.msg.as_deref()) {
        Some((FlashKind::Ok, msg)) => Some(msg),
        _ => None,
    };
    render_html(
        StatusCode::OK,
        &LoginTemplate {
            notice,
            error: None,
            next_path,
        },
    )
}

async fn post_login(State(state): State<AppState>, body: Bytes) -> Response {
    let Some(admin_auth) = &state.admin_auth else {
        return render_disabled();
    };
    let pairs = match parse_form_pairs(&body) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let mut password: Option<SecretText> = None;
    let mut next_raw: Option<String> = None;
    for (k, v) in pairs {
        match k.as_str() {
            "password" => {
                if password.is_some() {
                    return plain_error(StatusCode::BAD_REQUEST, "duplicate field: password");
                }
                password = Some(SecretText::new(v));
            }
            "next" => {
                if next_raw.is_some() {
                    return plain_error(StatusCode::BAD_REQUEST, "duplicate field: next");
                }
                next_raw = Some(v);
            }
            _ => {
                return plain_error(StatusCode::BAD_REQUEST, "unknown form field");
            }
        }
    }
    let next_path = sanitize_next_path(next_raw.as_deref());

    let now_ms = state.clock.now_ms();
    if let Err(retry_after) = state.admin_login_limiter.check(now_ms) {
        let mut resp = render_html(
            StatusCode::TOO_MANY_REQUESTS,
            &LoginTemplate {
                notice: None,
                error: Some("Too many failed login attempts. Please wait a moment and try again."),
                next_path,
            },
        );
        if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, val);
        }
        return resp;
    }

    let valid = password
        .as_ref()
        .is_some_and(|candidate| admin_auth.verify_password(candidate));
    if !valid {
        state.admin_login_limiter.record_failure(now_ms);
        tracing::warn!("admin login rejected: invalid password");
        return render_html(
            StatusCode::UNAUTHORIZED,
            &LoginTemplate {
                notice: None,
                error: Some("Invalid password."),
                next_path,
            },
        );
    }

    state.admin_login_limiter.record_success();
    let issued = match admin_auth.issue_session(now_ms / 1000) {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(error = %err, "failed to issue admin session");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let mut resp = redirect_see_other(next_path.unwrap_or("/"));
    let cookie_header = format!(
        "{SESSION_COOKIE_NAME}={}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
        issued.cookie_value.expose(),
        issued.max_age_secs
    );
    if let Ok(val) = HeaderValue::from_str(&cookie_header) {
        resp.headers_mut().insert(SET_COOKIE, val);
    }
    resp
}

async fn post_logout(session: AdminSession, body: Bytes) -> Response {
    let pairs = match parse_form_pairs(&body) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let mut csrf: Option<SecretText> = None;
    for (k, v) in pairs {
        match k.as_str() {
            "csrf_token" => {
                if csrf.is_some() {
                    return plain_error(StatusCode::BAD_REQUEST, "duplicate field: csrf_token");
                }
                csrf = Some(SecretText::new(v));
            }
            _ => return plain_error(StatusCode::BAD_REQUEST, "unknown form field"),
        }
    }
    if !session.verify_csrf(csrf.as_ref()) {
        return csrf_forbidden();
    }

    let mut resp = redirect_see_other("/login?msg=logged_out");
    resp.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_static(
            "lumen_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
        ),
    );
    resp
}

async fn get_status(
    State(state): State<AppState>,
    session: AdminSession,
    Query(query): Query<StatusQuery>,
) -> Response {
    let now_ms = state.clock.now_ms();
    let accounts_raw = match state.db.list_account_dashboard().await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "failed loading accounts for status page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let devices_raw = match state.db.list_device_dashboard().await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::error!(error = %err, "failed loading devices for status page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let cache_summary = match state.db.cache_summary().await {
        Ok(summary) => summary,
        Err(err) => {
            tracing::error!(error = %err, "failed loading cache summary for status page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let total_media_items: i64 = accounts_raw.iter().map(|a| a.item_count).sum();
    let accounts = accounts_raw
        .into_iter()
        .map(|a| {
            let (status_label, status_class) = match a.status {
                AccountStatus::Ok => ("ok", "badge-ok"),
                AccountStatus::Syncing => ("syncing", "badge-warn"),
                AccountStatus::NeedsRelink => ("needs relink", "badge-err"),
            };
            AccountView {
                id: a.id,
                email: a.email.unwrap_or_else(|| format!("account #{}", a.id)),
                provider: a.provider.as_str(),
                status_label,
                status_class,
                sync_status: a.sync_status,
                item_count: a.item_count,
                last_sync_label: a.last_sync_at.map(|ts| format_age(now_ms, ts)),
                last_error: a.last_error,
            }
        })
        .collect();
    let devices = devices_raw
        .into_iter()
        .map(|d| DeviceView {
            id: d.id,
            name: d.name,
            account_count: d.account_count,
            last_seen_label: d.last_seen.map(|ts| format_age(now_ms, ts)),
        })
        .collect();

    let (notice, warning) = match flash_message(query.msg.as_deref()) {
        Some((FlashKind::Ok, msg)) => (Some(msg), None),
        Some((FlashKind::Warn, msg)) => (None, Some(msg)),
        None => (None, None),
    };

    render_html(
        StatusCode::OK,
        &StatusTemplate {
            csrf_token: session.csrf_token(),
            notice,
            warning,
            total_media_items,
            cache_entries: cache_summary.positive_entries,
            cache_size_human: format_bytes(cache_summary.total_bytes),
            sync_available: state.sync_worker.is_some(),
            accounts,
            devices,
        },
    )
}

async fn get_link(State(state): State<AppState>, session: AdminSession) -> Response {
    render_html(
        StatusCode::OK,
        &LinkTemplate {
            csrf_token: session.csrf_token(),
            error: None,
            linker_available: state.account_linker.is_some(),
        },
    )
}

async fn post_link(
    State(state): State<AppState>,
    session: AdminSession,
    body: Bytes,
) -> Response {
    let pairs = match parse_form_pairs(&body) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let mut csrf: Option<SecretText> = None;
    let mut oauth_token: Option<SecretText> = None;
    for (k, v) in pairs {
        match k.as_str() {
            "csrf_token" => {
                if csrf.is_some() {
                    return plain_error(StatusCode::BAD_REQUEST, "duplicate field: csrf_token");
                }
                csrf = Some(SecretText::new(v));
            }
            "oauth_token" => {
                if oauth_token.is_some() {
                    return plain_error(StatusCode::BAD_REQUEST, "duplicate field: oauth_token");
                }
                oauth_token = Some(SecretText::new(v));
            }
            _ => return plain_error(StatusCode::BAD_REQUEST, "unknown form field"),
        }
    }
    if !session.verify_csrf(csrf.as_ref()) {
        return csrf_forbidden();
    }

    let Some(linker) = &state.account_linker else {
        return render_html(
            StatusCode::SERVICE_UNAVAILABLE,
            &LinkTemplate {
                csrf_token: session.csrf_token(),
                error: Some("Google account linking is not configured on this server."),
                linker_available: false,
            },
        );
    };

    let Some(token) = oauth_token.filter(|t| !t.expose().trim().is_empty()) else {
        return render_html(
            StatusCode::BAD_REQUEST,
            &LinkTemplate {
                csrf_token: session.csrf_token(),
                error: Some("Please paste a non-empty oauth_token cookie."),
                linker_available: true,
            },
        );
    };

    match linker.link_google(&token).await {
        Ok(account) => {
            tracing::info!(account_id = account.id, "linked Google account via admin web UI");
            if let Some(worker) = &state.sync_worker {
                match worker.trigger_account_after_relink(account.id).await {
                    Ok(TriggerOutcome::Started) => {}
                    Ok(TriggerOutcome::Queued) => {
                        tracing::info!(
                            account_id = account.id,
                            "queued post-relink sync behind in-flight account sync"
                        );
                    }
                    Ok(
                        outcome @ (TriggerOutcome::AlreadyRunning
                        | TriggerOutcome::Busy
                        | TriggerOutcome::ShuttingDown),
                    ) => {
                        tracing::info!(
                            account_id = account.id,
                            ?outcome,
                            "post-link sync was not started immediately"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            account_id = account.id,
                            error = %err,
                            "failed to trigger initial sync after web link"
                        );
                    }
                }
            }
            redirect_see_other("/?msg=account_linked")
        }
        Err(err) => {
            let (status, msg) = match &err {
                AppError::BadRequest(_) => (
                    StatusCode::BAD_REQUEST,
                    "Invalid oauth_token input. Copy the full cookie value and try again.",
                ),
                AppError::NeedsRelink => (
                    StatusCode::BAD_GATEWAY,
                    "Google rejected the credential. Obtain a fresh single-use oauth_token cookie and try again.",
                ),
                AppError::Upstream(_) => (
                    StatusCode::BAD_GATEWAY,
                    "Google authentication failed. Because the oauth_token cookie is single-use, obtain a fresh cookie before retrying.",
                ),
                AppError::Config(_)
                | AppError::Db(_)
                | AppError::Migrate(_)
                | AppError::Io(_)
                | AppError::Crypto(_)
                | AppError::Unauthorized
                | AppError::NotFound
                | AppError::SyncConflict
                | AppError::CacheLocked
                | AppError::PairingExpired
                | AppError::PairingLocked
                | AppError::PairingAlreadyApproved
                | AppError::RateLimited { .. }
                | AppError::Internal(_) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal error while linking account. Check server logs.",
                ),
            };
            tracing::warn!(error_code = err.code(), "web Google link failed");
            render_html(
                status,
                &LinkTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some(msg),
                    linker_available: true,
                },
            )
        }
    }
}

async fn get_pair(
    State(state): State<AppState>,
    session: AdminSession,
    Query(query): Query<PairQuery>,
) -> Response {
    let accounts = match load_pair_account_options(&state.db).await {
        Ok(a) => a,
        Err(err) => {
            tracing::error!(error = %err, "failed loading accounts for pair page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let prefill_code = sanitize_prefill_code(query.code.as_deref());
    render_html(
        StatusCode::OK,
        &PairTemplate {
            csrf_token: session.csrf_token(),
            error: None,
            prefill_code,
            device_name: "Lumen TV".to_string(),
            accounts,
        },
    )
}

async fn post_pair(
    State(state): State<AppState>,
    session: AdminSession,
    body: Bytes,
) -> Response {
    let pairs = match parse_form_pairs(&body) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let mut csrf: Option<SecretText> = None;
    let mut user_code: Option<String> = None;
    let mut device_name: Option<String> = None;
    let mut raw_account_ids: Vec<String> = Vec::new();
    for (k, v) in pairs {
        match k.as_str() {
            "csrf_token" => {
                if csrf.is_some() {
                    return plain_error(StatusCode::BAD_REQUEST, "duplicate field: csrf_token");
                }
                csrf = Some(SecretText::new(v));
            }
            "user_code" => {
                if user_code.is_some() {
                    return plain_error(StatusCode::BAD_REQUEST, "duplicate field: user_code");
                }
                user_code = Some(v);
            }
            "device_name" => {
                if device_name.is_some() {
                    return plain_error(StatusCode::BAD_REQUEST, "duplicate field: device_name");
                }
                device_name = Some(v);
            }
            "account_id" => {
                raw_account_ids.push(v);
            }
            _ => return plain_error(StatusCode::BAD_REQUEST, "unknown form field"),
        }
    }
    if !session.verify_csrf(csrf.as_ref()) {
        return csrf_forbidden();
    }

    let accounts = match load_pair_account_options(&state.db).await {
        Ok(a) => a,
        Err(err) => {
            tracing::error!(error = %err, "failed loading accounts for pair approval");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let valid_ids: HashSet<i64> = accounts.iter().map(|a| a.id).collect();

    let mut selected_account_ids = Vec::with_capacity(raw_account_ids.len());
    for raw_id in &raw_account_ids {
        let Ok(id) = raw_id.trim().parse::<i64>() else {
            return render_html(
                StatusCode::BAD_REQUEST,
                &PairTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some("Invalid account selection."),
                    prefill_code: sanitize_prefill_code(user_code.as_deref()),
                    device_name: device_name.unwrap_or_else(|| "Lumen TV".to_string()),
                    accounts,
                },
            );
        };
        if !valid_ids.contains(&id) {
            return render_html(
                StatusCode::BAD_REQUEST,
                &PairTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some("Selected account does not exist."),
                    prefill_code: sanitize_prefill_code(user_code.as_deref()),
                    device_name: device_name.unwrap_or_else(|| "Lumen TV".to_string()),
                    accounts,
                },
            );
        }
        selected_account_ids.push(id);
    }

    let code_str = user_code.unwrap_or_default();
    let name_str = device_name.unwrap_or_else(|| "Lumen TV".to_string());
    if code_str.trim().is_empty() {
        return render_html(
            StatusCode::BAD_REQUEST,
            &PairTemplate {
                csrf_token: session.csrf_token(),
                error: Some("Enter the 8-character code displayed on your TV."),
                prefill_code: String::new(),
                device_name: name_str,
                accounts,
            },
        );
    }

    let now_ms = state.clock.now_ms();
    match state
        .db
        .approve_pairing(&code_str, &name_str, &selected_account_ids, now_ms)
        .await
    {
        Ok(device) => {
            tracing::info!(device_id = device.id, "approved TV pairing via admin web UI");
            redirect_see_other("/?msg=device_approved")
        }
        Err(err) => {
            let (status, msg) = match err {
                AppError::NotFound => (
                    StatusCode::NOT_FOUND,
                    "Pairing code not found. Double-check the code on your TV and try again.",
                ),
                AppError::PairingExpired => (
                    StatusCode::GONE,
                    "This pairing code has expired. Start pairing again on your TV.",
                ),
                AppError::PairingLocked => (
                    StatusCode::GONE,
                    "This pairing code was locked after too many invalid attempts. Start pairing again on your TV.",
                ),
                AppError::PairingAlreadyApproved => (
                    StatusCode::CONFLICT,
                    "This pairing code has already been approved.",
                ),
                AppError::BadRequest(_) => (StatusCode::BAD_REQUEST, "Invalid pairing request."),
                AppError::Config(_)
                | AppError::Db(_)
                | AppError::Migrate(_)
                | AppError::Io(_)
                | AppError::Crypto(_)
                | AppError::Unauthorized
                | AppError::NeedsRelink
                | AppError::SyncConflict
                | AppError::CacheLocked
                | AppError::RateLimited { .. }
                | AppError::Upstream(_)
                | AppError::Internal(_) => {
                    tracing::error!(error = %err, "unexpected error approving pairing via web");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Internal error while approving TV.",
                    )
                }
            };
            render_html(
                status,
                &PairTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some(msg),
                    prefill_code: sanitize_prefill_code(Some(&code_str)),
                    device_name: name_str,
                    accounts,
                },
            )
        }
    }
}

async fn post_sync(
    State(state): State<AppState>,
    session: AdminSession,
    body: Bytes,
) -> Response {
    let pairs = match parse_form_pairs(&body) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let mut csrf: Option<SecretText> = None;
    let mut account_id_raw: Option<String> = None;
    for (k, v) in pairs {
        match k.as_str() {
            "csrf_token" => {
                if csrf.is_some() {
                    return plain_error(StatusCode::BAD_REQUEST, "duplicate field: csrf_token");
                }
                csrf = Some(SecretText::new(v));
            }
            "account_id" => {
                if account_id_raw.is_some() {
                    return plain_error(StatusCode::BAD_REQUEST, "duplicate field: account_id");
                }
                account_id_raw = Some(v);
            }
            _ => return plain_error(StatusCode::BAD_REQUEST, "unknown form field"),
        }
    }
    if !session.verify_csrf(csrf.as_ref()) {
        return csrf_forbidden();
    }

    let Some(worker) = &state.sync_worker else {
        return redirect_see_other("/?msg=sync_unavailable");
    };

    match account_id_raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_id) => {
            let Ok(account_id) = raw_id.parse::<i64>() else {
                return plain_error(StatusCode::BAD_REQUEST, "invalid account_id");
            };
            match worker.trigger_account(account_id).await {
                Ok(TriggerOutcome::Started | TriggerOutcome::Queued) => {
                    redirect_see_other("/?msg=sync_started")
                }
                Ok(TriggerOutcome::AlreadyRunning) => {
                    redirect_see_other("/?msg=sync_already_running")
                }
                Ok(TriggerOutcome::Busy) => redirect_see_other("/?msg=sync_busy"),
                Ok(TriggerOutcome::ShuttingDown) => redirect_see_other("/?msg=sync_shutting_down"),
                Err(AppError::NotFound) => plain_error(StatusCode::NOT_FOUND, "account not found"),
                Err(err) => {
                    tracing::error!(account_id, error = %err, "web sync trigger failed");
                    plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
                }
            }
        }
        None => match worker.trigger_all_eligible().await {
            Ok(summary) if summary.shutting_down => redirect_see_other("/?msg=sync_shutting_down"),
            Ok(summary) if summary.started > 0 => redirect_see_other("/?msg=sync_started"),
            Ok(summary) if summary.already_running > 0 => {
                redirect_see_other("/?msg=sync_already_running")
            }
            Ok(summary) if summary.skipped_needs_relink > 0 => {
                redirect_see_other("/?msg=sync_skipped_relink")
            }
            Ok(summary) if summary.busy > 0 => redirect_see_other("/?msg=sync_busy"),
            Ok(_) => redirect_see_other("/"),
            Err(err) => {
                tracing::error!(error = %err, "web sync-all trigger failed");
                plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        },
    }
}

// --- Helpers ---

async fn load_pair_account_options(db: &Db) -> AppResult<Vec<PairAccountOption>> {
    let accounts = db.list_accounts().await?;
    Ok(accounts
        .into_iter()
        .map(|a| PairAccountOption {
            id: a.id,
            email: a.email.unwrap_or_else(|| format!("account #{}", a.id)),
            provider: a.provider.as_str(),
        })
        .collect())
}

fn sanitize_prefill_code(raw: Option<&str>) -> String {
    let Some(s) = raw else {
        return String::new();
    };
    let trimmed = s.trim();
    if trimmed.len() <= 16
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b' ')
    {
        trimmed.to_ascii_uppercase()
    } else {
        String::new()
    }
}

fn parse_form_pairs(body: &Bytes) -> Result<Vec<(String, String)>, Response> {
    if body.len() > MAX_WEB_FORM_BYTES {
        return Err(plain_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        ));
    }
    let mut pairs = Vec::new();
    for (k, v) in form_urlencoded::parse(body) {
        if pairs.len() >= MAX_FORM_FIELDS {
            return Err(plain_error(
                StatusCode::BAD_REQUEST,
                "too many form fields",
            ));
        }
        pairs.push((k.into_owned(), v.into_owned()));
    }
    Ok(pairs)
}

fn apply_security_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER_VALUE),
    );
}

fn render_html<T: Template>(status: StatusCode, tmpl: &T) -> Response {
    match tmpl.render() {
        Ok(html) => {
            let mut resp = (status, html).into_response();
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            apply_security_headers(&mut resp);
            resp
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to render HTML template");
            plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

fn render_disabled() -> Response {
    render_html(StatusCode::SERVICE_UNAVAILABLE, &DisabledTemplate)
}

fn redirect_see_other(location: &str) -> Response {
    let mut resp = StatusCode::SEE_OTHER.into_response();
    if let Ok(val) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(LOCATION, val);
    }
    apply_security_headers(&mut resp);
    resp
}

fn plain_error(status: StatusCode, msg: &'static str) -> Response {
    let mut resp = (status, msg).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    apply_security_headers(&mut resp);
    resp
}

fn csrf_forbidden() -> Response {
    plain_error(
        StatusCode::FORBIDDEN,
        "Invalid or missing CSRF token. Reload the page and try again.",
    )
}

fn format_bytes(bytes: i64) -> String {
    let b = u64::try_from(bytes.max(0)).unwrap_or(0);
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if b >= GIB {
        format!("{}.{} GiB", b / GIB, ((b % GIB) * 10) / GIB)
    } else if b >= MIB {
        format!("{}.{} MiB", b / MIB, ((b % MIB) * 10) / MIB)
    } else if b >= KIB {
        format!("{}.{} KiB", b / KIB, ((b % KIB) * 10) / KIB)
    } else {
        format!("{b} B")
    }
}

fn format_age(now_ms: i64, then_ms: i64) -> String {
    let delta_secs = now_ms.saturating_sub(then_ms).max(0) / 1000;
    if delta_secs < 60 {
        "just now".to_string()
    } else if delta_secs < 3600 {
        format!("{}m ago", delta_secs / 60)
    } else if delta_secs < 86_400 {
        format!("{}h ago", delta_secs / 3600)
    } else {
        format!("{}d ago", delta_secs / 86_400)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_cookie_sign_verify_expiry_tamper_and_password_rotation() {
        let master = MasterKey::generate().expect("master");
        let auth =
            AdminAuth::from_master_key(&master, SecretText::new("super-secret-pw"))
                .with_session_ttl(3600);

        let now = 1_700_000_000;
        let issued = auth.issue_session(now).expect("issue");
        let verified = auth
            .verify_session(issued.cookie_value.expose(), now + 10)
            .expect("valid session");
        assert_eq!(verified.issued_at, now);
        assert_eq!(verified.expires_at, now + 3600);
        assert!(verified.verify_csrf(Some(&issued.csrf_token)));
        assert!(!verified.verify_csrf(Some(&SecretText::new("wrong-csrf"))));
        assert!(!verified.verify_csrf(None));

        // Expired at exp boundary.
        assert!(
            auth.verify_session(issued.cookie_value.expose(), now + 3600)
                .is_none()
        );

        // Tampered payload fails MAC check.
        let tampered = issued.cookie_value.expose().replacen("v1.", "v2.", 1);
        assert!(auth.verify_session(&tampered, now + 10).is_none());

        // Rotating admin password invalidates all prior sessions.
        let rotated = AdminAuth::from_master_key(&master, SecretText::new("new-password"));
        assert!(
            rotated
                .verify_session(issued.cookie_value.expose(), now + 10)
                .is_none()
        );

        // Debug redaction never leaks password, cookie value, or CSRF token.
        let dbg_auth = format!("{auth:?}");
        assert!(!dbg_auth.contains("super-secret-pw"));
        let dbg_issued = format!("{issued:?}");
        assert!(!dbg_issued.contains(issued.cookie_value.expose()));
        assert!(!dbg_issued.contains(issued.csrf_token.expose()));
    }

    #[test]
    fn next_path_allowlist_blocks_open_redirects() {
        assert_eq!(sanitize_next_path(Some("/")), Some("/"));
        assert_eq!(sanitize_next_path(Some("/pair")), Some("/pair"));
        assert_eq!(sanitize_next_path(Some("/link")), Some("/link"));
        assert_eq!(sanitize_next_path(Some("//evil.example")), None);
        assert_eq!(sanitize_next_path(Some("https://evil.example/pair")), None);
        assert_eq!(sanitize_next_path(Some("/pair?x=1")), None);
        assert_eq!(sanitize_next_path(Some("/\\evil.example")), None);
    }

    #[test]
    fn login_rate_limiter_locks_and_recovers_after_window() {
        let limiter = AdminLoginRateLimiter::new(3, 60_000);
        let t0 = 1_000_000;
        for i in 0..3 {
            limiter.check(t0 + i * 1000).expect("allowed");
            limiter.record_failure(t0 + i * 1000);
        }
        let wait = limiter.check(t0 + 5000).expect_err("locked");
        assert!((55..=56).contains(&wait));
        limiter.check(t0 + 60_000).expect("window expired");
    }

    #[test]
    fn format_bytes_and_age() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.0 MiB");
        assert_eq!(format_age(100_000, 70_000), "just now");
        assert_eq!(format_age(200_000, 20_000), "3m ago");
    }
}
