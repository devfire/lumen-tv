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
//!   that session. That token (unreadable cross-origin, and withheld with the
//!   `SameSite=Lax` cookie on cross-site POSTs) is the CSRF defence for
//!   authenticated POSTs: the `Origin`/`Host` fetch-metadata heuristic is
//!   *not* applied to them, because it false-positives on legitimate LAN
//!   access (trailing-dot/underscore/mDNS hostnames, port-forwarding or
//!   TLS-terminating proxies) even when a valid CSRF token is presented.
//!   The heuristic is kept only on pre-auth `POST /login`, where no CSRF
//!   token exists yet and it stops cross-site POSTs consuming the login
//!   rate-limit budget (admin lockout DoS).
//! - Askama auto-escapes all HTML output (`|safe` is never used), responses
//!   carry strict CSP (`default-src 'none'; style-src 'unsafe-inline';
//!   form-action 'self'; frame-ancestors 'none'; base-uri 'none'`),
//!   `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and
//!   `Cache-Control: no-store`.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use askama::Template;
use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Query, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, REFERRER_POLICY,
    RETRY_AFTER, SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::crypto::{HmacKey, MasterKey, SecretText, random_token, sha256_hex};
use crate::db::Db;
use crate::db::accounts::{Account, AccountStatus};
use crate::error::{AppError, AppResult};
use crate::providers::google::auth::GoogleAuth;
use crate::providers::google::{GoogleAuthCache, link_google_account};
use crate::sync_worker::TriggerOutcome;

use super::{AppState, PeerIp, has_content_type, is_cross_origin_browser_request};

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
/// Maximum number of `lumen_session` cookie values inspected per request.
const MAX_SESSION_COOKIES_INSPECTED: usize = 16;
/// Maximum tolerated forward clock skew for session `iat` (seconds).
const MAX_CLOCK_SKEW_SECS: i64 = 60;
/// Default login rate limiter: 5 failed attempts per 60 seconds per peer IP,
/// with a larger global backstop across all clients.
pub const DEFAULT_MAX_LOGIN_FAILURES: usize = 5;
const DEFAULT_GLOBAL_LOGIN_MULTIPLIER: usize = 6;
pub const DEFAULT_MAX_GLOBAL_LOGIN_FAILURES: usize =
    DEFAULT_MAX_LOGIN_FAILURES * DEFAULT_GLOBAL_LOGIN_MULTIPLIER;
pub const DEFAULT_LOGIN_WINDOW_MS: i64 = 60_000;
/// Maximum distinct peer IPs tracked simultaneously in [`AdminLoginRateLimiter`].
pub const MAX_TRACKED_LOGIN_IPS: usize = 1024;
/// Maximum individually revoked session IDs held in memory before falling back
/// to a session epoch bump (bounds memory without resurrecting revoked cookies).
pub const MAX_REVOKED_SESSIONS: usize = 1024;
const SESSION_VERSION: &str = "v1";
const CSP_HEADER_VALUE: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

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
    auth_cache: Option<Arc<GoogleAuthCache>>,
}

impl GoogleAccountLinker {
    pub fn new(
        db: Db,
        master_key: Arc<MasterKey>,
        auth: GoogleAuth,
        auth_cache: Option<Arc<GoogleAuthCache>>,
    ) -> Self {
        Self {
            db,
            master_key,
            auth,
            auth_cache,
        }
    }
}

#[async_trait]
impl AccountLinker for GoogleAccountLinker {
    async fn link_google(&self, oauth_token: &SecretText) -> AppResult<Account> {
        let account =
            link_google_account(&self.db, &self.master_key, &self.auth, oauth_token).await?;
        if let Some(cache) = &self.auth_cache {
            cache.invalidate_account(account.id);
        }
        Ok(account)
    }
}

#[derive(Debug, Default)]
struct RevocationState {
    epoch: u64,
    /// Maps `session_id` (`sha256_hex` of the session's random CSRF token) to
    /// its expiry timestamp (`expires_at`, unix seconds).
    revoked: HashMap<String, i64>,
}

/// Outcome of inspecting a `lumen_session` cookie value.
#[derive(Debug)]
pub enum SessionStatus {
    Valid(AdminSession),
    Expired,
    Revoked,
    Invalid,
}

/// Admin authentication and signed session cookie manager.
#[derive(Debug, Clone)]
pub struct AdminAuth {
    password: SecretText,
    signing_key: Arc<HmacKey>,
    session_ttl_secs: u64,
    revocations: Arc<Mutex<RevocationState>>,
}

/// Freshly signed session cookie ready for `Set-Cookie`.
#[derive(Debug)]
pub struct IssuedSession {
    pub cookie_value: SecretText,
    pub csrf_token: SecretText,
    pub max_age_secs: u64,
}

/// Authenticated admin session extracted from a signed, unexpired, non-revoked
/// `lumen_session` cookie.
#[derive(Debug, Clone)]
pub struct AdminSession {
    session_id: String,
    epoch: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    csrf_token: SecretText,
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
            revocations: Arc::new(Mutex::new(RevocationState::default())),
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
        self.signing_key
            .verify_secret_text(candidate, &self.password)
    }

    /// Mint a signed, expiring session cookie with a fresh 256-bit CSRF token
    /// bound to the current server-side session epoch.
    pub fn issue_session(&self, now_secs: i64) -> AppResult<IssuedSession> {
        let epoch = self
            .revocations
            .lock()
            .map_err(|_| AppError::Internal("admin session revocation lock poisoned".to_string()))?
            .epoch;
        let csrf_raw = random_token(32)?;
        let ttl = i64::try_from(self.session_ttl_secs).unwrap_or(i64::MAX);
        let exp = now_secs.saturating_add(ttl);
        // `payload` and `cookie_value` embed the raw CSRF token; hold them
        // in SecretText so their buffers are zeroized on drop.
        let payload = SecretText::new(format!(
            "{SESSION_VERSION}.{epoch}.{now_secs}.{exp}.{}",
            csrf_raw.expose()
        ));
        let tag = self.signing_key.sign(payload.expose().as_bytes())?;
        let tag_b64 = URL_SAFE_NO_PAD.encode(tag);
        let cookie_value = SecretText::new(format!("{}.{tag_b64}", payload.expose()));
        Ok(IssuedSession {
            cookie_value,
            csrf_token: csrf_raw,
            max_age_secs: self.session_ttl_secs,
        })
    }

    /// Verify a `lumen_session` cookie value in constant time and classify
    /// whether it is valid, expired, revoked, or invalid.
    pub fn inspect_session(&self, raw_cookie: &str, now_secs: i64) -> SessionStatus {
        if raw_cookie.is_empty() || raw_cookie.len() > MAX_SESSION_COOKIE_LEN {
            return SessionStatus::Invalid;
        }
        let Some((payload, tag_b64)) = raw_cookie.rsplit_once('.') else {
            return SessionStatus::Invalid;
        };
        let Ok(tag) = URL_SAFE_NO_PAD.decode(tag_b64) else {
            return SessionStatus::Invalid;
        };
        if tag.len() != 32 {
            return SessionStatus::Invalid;
        }
        // Verify MAC before trusting or parsing any payload field.
        if !self.signing_key.verify(payload.as_bytes(), &tag) {
            return SessionStatus::Invalid;
        }
        let mut parts = payload.split('.');
        let (Some(version), Some(epoch_str), Some(iat_str), Some(exp_str), Some(csrf)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return SessionStatus::Invalid;
        };
        if parts.next().is_some() || version != SESSION_VERSION {
            return SessionStatus::Invalid;
        }
        let (Ok(epoch), Ok(issued_at), Ok(expires_at)) = (
            epoch_str.parse::<u64>(),
            iat_str.parse::<i64>(),
            exp_str.parse::<i64>(),
        ) else {
            return SessionStatus::Invalid;
        };
        if issued_at > now_secs.saturating_add(MAX_CLOCK_SKEW_SECS) || expires_at <= issued_at {
            return SessionStatus::Invalid;
        }
        if csrf.len() < 32
            || csrf.len() > 128
            || !csrf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return SessionStatus::Invalid;
        }
        if now_secs >= expires_at {
            return SessionStatus::Expired;
        }

        let session_id = sha256_hex(csrf.as_bytes());
        let Ok(state) = self.revocations.lock() else {
            return SessionStatus::Invalid;
        };
        if epoch != state.epoch || state.revoked.contains_key(&session_id) {
            return SessionStatus::Revoked;
        }

        SessionStatus::Valid(AdminSession {
            session_id,
            epoch,
            issued_at,
            expires_at,
            csrf_token: SecretText::new(csrf),
        })
    }

    /// Verify a `lumen_session` cookie value in constant time and check its
    /// expiry and revocation state against `now_secs`.
    pub fn verify_session(&self, raw_cookie: &str, now_secs: i64) -> Option<AdminSession> {
        match self.inspect_session(raw_cookie, now_secs) {
            SessionStatus::Valid(session) => Some(session),
            SessionStatus::Expired | SessionStatus::Revoked | SessionStatus::Invalid => None,
        }
    }

    /// Revoke an active admin session server-side until its expiry.
    ///
    /// Expired entries are pruned on every logout; if the bounded revocation
    /// set ever reaches [`MAX_REVOKED_SESSIONS`], the server bumps its session
    /// epoch and clears the set so memory stays strictly bounded and no
    /// revoked cookie can ever be resurrected by eviction.
    pub fn revoke_session(&self, session: &AdminSession, now_secs: i64) -> AppResult<()> {
        let mut state = self.revocations.lock().map_err(|_| {
            AppError::Internal("admin session revocation lock poisoned".to_string())
        })?;
        state.revoked.retain(|_, exp| *exp > now_secs);
        if session.epoch != state.epoch || session.expires_at <= now_secs {
            return Ok(());
        }
        if state.revoked.contains_key(&session.session_id) {
            return Ok(());
        }
        if state.revoked.len() >= MAX_REVOKED_SESSIONS {
            state.epoch = state
                .epoch
                .checked_add(1)
                .ok_or_else(|| AppError::Internal("admin session epoch exhausted".to_string()))?;
            state.revoked.clear();
        } else {
            state
                .revoked
                .insert(session.session_id.clone(), session.expires_at);
        }
        Ok(())
    }
}

/// Bounded sliding-window login rate limiter backed by the shared [`Clock`],
/// keyed by unspoofable peer socket IP with a larger global backstop.
///
/// Uses atomic check-and-reserve ([`Self::try_acquire`]) so concurrent login
/// attempts on a multi-threaded runtime cannot bypass the window via a
/// check-then-record race.
#[derive(Clone)]
pub struct AdminLoginRateLimiter {
    inner: Arc<Mutex<LoginLimiterState>>,
    max_failures_per_ip: usize,
    max_global_failures: usize,
    window_ms: i64,
}

#[derive(Default)]
struct LoginLimiterState {
    per_ip: HashMap<IpAddr, VecDeque<i64>>,
    global: VecDeque<(IpAddr, i64)>,
}

/// Atomic reservation returned by [`AdminLoginRateLimiter::try_acquire`].
///
/// The attempt counts as a failure by default (including on password mismatch
/// or mid-flight request cancellation). Call [`Self::record_success`] once
/// authentication succeeds to clear this peer IP's failure entries.
#[must_use = "login reservation remains counted as a failure unless record_success is called"]
pub struct LoginAttemptGuard {
    inner: Arc<Mutex<LoginLimiterState>>,
    peer_ip: IpAddr,
}

impl fmt::Debug for LoginAttemptGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { inner: _, peer_ip } = self;
        f.debug_struct("LoginAttemptGuard")
            .field("peer_ip", peer_ip)
            .finish()
    }
}

impl LoginAttemptGuard {
    /// Release this peer IP's failure window (including this reserved attempt)
    /// and remove this peer IP's entries from the global backstop without
    /// erasing other clients' failures.
    pub fn record_success(self) {
        if let Ok(mut state) = self.inner.lock() {
            state.per_ip.remove(&self.peer_ip);
            state.global.retain(|(ip, _)| *ip != self.peer_ip);
        }
    }

    /// Explicitly retain the reserved slot as a failure (equivalent to dropping
    /// the guard).
    pub fn record_failure(self) {
        // Reservation was already recorded atomically in `try_acquire`.
    }
}

impl Default for AdminLoginRateLimiter {
    fn default() -> Self {
        Self::with_limits(
            DEFAULT_MAX_LOGIN_FAILURES,
            DEFAULT_MAX_GLOBAL_LOGIN_FAILURES,
            DEFAULT_LOGIN_WINDOW_MS,
        )
    }
}

impl AdminLoginRateLimiter {
    pub fn new(max_failures_per_ip: usize, window_ms: i64) -> Self {
        let per_ip = max_failures_per_ip.max(1);
        let global = per_ip.saturating_mul(DEFAULT_GLOBAL_LOGIN_MULTIPLIER);
        Self::with_limits(per_ip, global, window_ms)
    }

    pub fn with_limits(
        max_failures_per_ip: usize,
        max_global_failures: usize,
        window_ms: i64,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(LoginLimiterState::default())),
            max_failures_per_ip: max_failures_per_ip.max(1),
            max_global_failures: max_global_failures.max(1),
            window_ms: window_ms.max(1000),
        }
    }

    /// Atomically verify that `peer_ip` and the global backstop are within
    /// budget and reserve one failure slot for this login attempt.
    ///
    /// Checking the per-IP window before touching the global window ensures a
    /// single LAN host spamming bad passwords can never exhaust the global
    /// backstop and lock out the real admin on another host.
    pub fn try_acquire(&self, peer_ip: IpAddr, now_ms: i64) -> Result<LoginAttemptGuard, u64> {
        let Ok(mut state) = self.inner.lock() else {
            return Err(60);
        };
        let cutoff = now_ms.saturating_sub(self.window_ms);

        prune_global_window(&mut state.global, cutoff);

        let remove_empty = if let Some(ip_q) = state.per_ip.get_mut(&peer_ip) {
            prune_window(ip_q, cutoff);
            if ip_q.len() >= self.max_failures_per_ip {
                let oldest = ip_q.front().copied().unwrap_or(now_ms);
                let wait_ms = oldest.saturating_add(self.window_ms).saturating_sub(now_ms);
                return Err(ceil_secs(wait_ms).max(1));
            }
            ip_q.is_empty()
        } else {
            false
        };
        if remove_empty {
            state.per_ip.remove(&peer_ip);
        }

        if state.global.len() >= self.max_global_failures {
            let oldest = state.global.front().map_or(now_ms, |(_, ts)| *ts);
            let wait_ms = oldest.saturating_add(self.window_ms).saturating_sub(now_ms);
            return Err(ceil_secs(wait_ms).max(1));
        }

        if !state.per_ip.contains_key(&peer_ip) && state.per_ip.len() >= MAX_TRACKED_LOGIN_IPS {
            state.per_ip.retain(|_, q| {
                prune_window(q, cutoff);
                !q.is_empty()
            });
            if state.per_ip.len() >= MAX_TRACKED_LOGIN_IPS
                && let Some(oldest_ip) = state
                    .per_ip
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(i64::MIN))
                    .map(|(ip, _)| *ip)
            {
                state.per_ip.remove(&oldest_ip);
            }
        }

        state.per_ip.entry(peer_ip).or_default().push_back(now_ms);
        state.global.push_back((peer_ip, now_ms));
        Ok(LoginAttemptGuard {
            inner: Arc::clone(&self.inner),
            peer_ip,
        })
    }
}

fn prune_window(q: &mut VecDeque<i64>, cutoff: i64) {
    while let Some(&front) = q.front() {
        if front <= cutoff {
            q.pop_front();
        } else {
            break;
        }
    }
}

fn prune_global_window(q: &mut VecDeque<(IpAddr, i64)>, cutoff: i64) {
    while let Some(&(_, front)) = q.front() {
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

fn extract_session_cookies(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|val| val.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .filter_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            (name.trim() == SESSION_COOKIE_NAME).then_some(value.trim())
        })
        .take(MAX_SESSION_COOKIES_INSPECTED)
}

/// Inspect all `lumen_session` cookies in the request, preferring the first
/// `Valid` session so a stale path-scoped cookie preceding a valid `Path=/`
/// cookie cannot shadow it (RFC 6265 §5.4). Falls back to `Expired`/`Revoked`
/// over `Invalid` so `post_logout` can still clear stale cookies cleanly.
fn inspect_session_cookies(
    admin_auth: &AdminAuth,
    headers: &HeaderMap,
    now_secs: i64,
) -> Option<SessionStatus> {
    let mut fallback: Option<SessionStatus> = None;
    for raw_cookie in extract_session_cookies(headers) {
        match admin_auth.inspect_session(raw_cookie, now_secs) {
            SessionStatus::Valid(session) => return Some(SessionStatus::Valid(session)),
            status @ (SessionStatus::Expired | SessionStatus::Revoked) => {
                if !matches!(
                    fallback,
                    Some(SessionStatus::Expired | SessionStatus::Revoked)
                ) {
                    fallback = Some(status);
                }
            }
            SessionStatus::Invalid => {
                if fallback.is_none() {
                    fallback = Some(SessionStatus::Invalid);
                }
            }
        }
    }
    fallback
}

/// Reject cross-origin browser login POSTs (`Sec-Fetch-Site: cross-site`, or
/// mismatched `Origin` when no `same-origin` fetch metadata overrides it) and
/// non-form `Content-Type` headers before any rate-limit or state-changing
/// work runs. Pre-auth only: no session/CSRF
/// token exists yet, and cross-site spam must not consume the per-IP login
/// failure budget. Logged (header values only, never credentials) so a
/// legitimate admin hitting this can be diagnosed from server logs.
fn check_login_post_request(headers: &HeaderMap) -> Result<(), Response> {
    if is_cross_origin_browser_request(headers) {
        tracing::warn!(
            origin = ?headers.get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok()),
            host = ?headers.get(axum::http::header::HOST).and_then(|v| v.to_str().ok()),
            sec_fetch_site = ?headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()),
            "rejected cross-origin admin login POST"
        );
        return Err(plain_error(
            StatusCode::FORBIDDEN,
            "Cross-origin request rejected.",
        ));
    }
    check_form_content_type(headers)
}

/// Gate for authenticated mutating POSTs: form `Content-Type` only. CSRF is
/// enforced by each handler's session-bound `csrf_token` verification before
/// any state change (see module docs); an `Origin`/`Host` mismatch must not
/// override a valid token, or legitimate LAN browsers behind proxies or on
/// dotted/underscore hostnames can never approve a TV.
fn check_authenticated_post_request(headers: &HeaderMap) -> Result<(), Response> {
    check_form_content_type(headers)
}

fn check_form_content_type(headers: &HeaderMap) -> Result<(), Response> {
    if !has_content_type(headers, "application/x-www-form-urlencoded") {
        return Err(plain_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/x-www-form-urlencoded.",
        ));
    }
    Ok(())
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
        "account_linked_sync_queued" => Some((
            FlashKind::Ok,
            "Google account linked; a fresh sync is queued behind the current run.",
        )),
        "account_linked_sync_running" => Some((
            FlashKind::Warn,
            "Google account linked, but a sync is already running; trigger a sync after it finishes.",
        )),
        "account_linked_sync_busy" => Some((
            FlashKind::Warn,
            "Google account linked, but the sync worker is busy; trigger a sync shortly.",
        )),
        "account_linked_shutting_down" => Some((
            FlashKind::Warn,
            "Google account linked, but the server is shutting down; sync will run on next startup.",
        )),
        "account_linked_sync_failed" => Some((
            FlashKind::Warn,
            "Google account linked, but triggering background sync failed; try Sync now.",
        )),
        "account_linked_no_sync" => Some((
            FlashKind::Warn,
            "Google account linked, but the background sync worker is not active on this server.",
        )),
        "device_approved" => Some((
            FlashKind::Ok,
            "TV approved. It will finish pairing on its next poll.",
        )),
        "device_accounts_updated" => Some((FlashKind::Ok, "TV account access updated.")),
        "device_revoked" => Some((FlashKind::Ok, "TV device revoked.")),
        "account_unlinked" => Some((
            FlashKind::Ok,
            "Google account unlinked and cached files cleaned up.",
        )),
        "sync_started" => Some((FlashKind::Ok, "Background library sync started.")),
        "resync_started" => Some((FlashKind::Ok, "Background full resync started.")),
        "sync_already_running" => Some((FlashKind::Warn, "Sync is already running.")),
        "sync_skipped_relink" => Some((
            FlashKind::Warn,
            "Account needs relinking before sync can run.",
        )),
        "sync_busy" => Some((FlashKind::Warn, "Sync worker is busy; try again shortly.")),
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
        let now = now_secs(state);
        if let Some(session) = extract_session_cookies(&parts.headers)
            .find_map(|cookie| admin_auth.verify_session(cookie, now))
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
/// bounded by [`MAX_WEB_FORM_BYTES`] and wrapped with security headers so
/// framework rejections (`400`, `405`, `413`) also carry full headers.
pub fn web_router() -> Router<AppState> {
    Router::new()
        .route("/", get(get_status))
        .route("/login", get(get_login).post(post_login))
        .route("/logout", post(post_logout))
        .route("/link", get(get_link).post(post_link))
        .route("/pair", get(get_pair).post(post_pair))
        .route(
            "/devices/{id}/accounts",
            get(get_device_accounts).post(post_device_accounts),
        )
        .route("/devices/{id}/revoke", post(post_device_revoke))
        .route("/accounts/{id}/unlink", post(post_account_unlink))
        .route("/sync", post(post_sync))
        .layer(DefaultBodyLimit::max(MAX_WEB_FORM_BYTES))
        .layer(middleware::from_fn(web_security_headers_middleware))
}

async fn web_security_headers_middleware(request: Request, next: Next) -> Response {
    let mut resp = next.run(request).await;
    apply_security_headers(&mut resp);
    resp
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
    paired_device_count: usize,
}

struct DeviceAccountOption {
    id: i64,
    email: String,
    provider: &'static str,
    linked: bool,
}

#[derive(Template)]
#[template(path = "device_accounts.html")]
struct DeviceAccountsTemplate<'a> {
    csrf_token: &'a str,
    error: Option<&'a str>,
    device_id: i64,
    device_name: String,
    accounts: Vec<DeviceAccountOption>,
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
    let now = now_secs(&state);
    if extract_session_cookies(&headers)
        .any(|cookie| admin_auth.verify_session(cookie, now).is_some())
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

async fn post_login(
    State(state): State<AppState>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let Some(admin_auth) = &state.admin_auth else {
        return Ok(render_disabled());
    };
    check_login_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let password = form.take_secret("password")?;
    let next_raw = form.take_unique("next")?;
    form.finish()?;
    let next_path = sanitize_next_path(next_raw.as_deref());

    let now_ms = state.clock.now_ms();
    let attempt = match state.admin_login_limiter.try_acquire(peer_ip, now_ms) {
        Ok(guard) => guard,
        Err(retry_after) => {
            let mut resp = render_html(
                StatusCode::TOO_MANY_REQUESTS,
                &LoginTemplate {
                    notice: None,
                    error: Some(
                        "Too many failed login attempts. Please wait a moment and try again.",
                    ),
                    next_path,
                },
            );
            if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, val);
            }
            return Ok(resp);
        }
    };

    let valid = password
        .as_ref()
        .is_some_and(|candidate| admin_auth.verify_password(candidate));
    if !valid {
        attempt.record_failure();
        tracing::warn!(%peer_ip, "admin login rejected: invalid password");
        return Ok(render_html(
            StatusCode::UNAUTHORIZED,
            &LoginTemplate {
                notice: None,
                error: Some("Invalid password."),
                next_path,
            },
        ));
    }

    attempt.record_success();
    let issued = match admin_auth.issue_session(now_ms / 1000) {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(error = %err, "failed to issue admin session");
            return Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ));
        }
    };

    let mut resp = redirect_see_other(next_path.unwrap_or("/"));
    if let Some(val) = session_set_cookie_header(issued.cookie_value.expose(), issued.max_age_secs)
    {
        resp.headers_mut().insert(SET_COOKIE, val);
    }
    Ok(resp)
}

fn session_set_cookie_header(value: &str, max_age_secs: u64) -> Option<HeaderValue> {
    let header = Zeroizing::new(format!(
        "{SESSION_COOKIE_NAME}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}"
    ));
    HeaderValue::from_str(&header).ok()
}

fn logout_redirect_clearing_cookie() -> Response {
    let mut resp = redirect_see_other("/login?msg=logged_out");
    if let Some(val) = session_set_cookie_header("", 0) {
        resp.headers_mut().insert(SET_COOKIE, val);
    }
    resp
}

async fn post_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    let Some(admin_auth) = &state.admin_auth else {
        return Ok(render_disabled());
    };
    check_authenticated_post_request(&headers)?;
    let now = now_secs(&state);
    let Some(session_status) = inspect_session_cookies(admin_auth, &headers, now) else {
        return Ok(plain_error(
            StatusCode::UNAUTHORIZED,
            "Admin session required; please sign in.",
        ));
    };
    if matches!(session_status, SessionStatus::Invalid) {
        return Ok(plain_error(
            StatusCode::UNAUTHORIZED,
            "Admin session required; please sign in.",
        ));
    }

    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    form.finish()?;

    Ok(match session_status {
        SessionStatus::Valid(session) => {
            if !session.verify_csrf(csrf.as_ref()) {
                return Ok(csrf_forbidden());
            }
            if let Err(err) = admin_auth.revoke_session(&session, now) {
                tracing::error!(error = %err, "failed to revoke admin session on logout");
                return Ok(plain_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal error",
                ));
            }
            logout_redirect_clearing_cookie()
        }
        SessionStatus::Expired | SessionStatus::Revoked => {
            // Session is already inactive; clear the stale browser cookie and
            // redirect cleanly instead of returning a raw 401.
            logout_redirect_clearing_cookie()
        }
        SessionStatus::Invalid => plain_error(
            StatusCode::UNAUTHORIZED,
            "Admin session required; please sign in.",
        ),
    })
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
    let paired_device_count = match state.db.list_devices().await {
        Ok(devices) => devices.len(),
        Err(err) => {
            tracing::error!(error = %err, "failed loading devices for link page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    render_html(
        StatusCode::OK,
        &LinkTemplate {
            csrf_token: session.csrf_token(),
            error: None,
            linker_available: state.account_linker.is_some(),
            paired_device_count,
        },
    )
}

async fn post_link(
    State(state): State<AppState>,
    session: AdminSession,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    let oauth_token = form.take_secret("oauth_token")?;
    let link_all_devices_raw = form.take_unique("link_all_devices")?;
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    let grant_all_devices = match link_all_devices_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => false,
        Some("1" | "on" | "true") => true,
        Some(_) => {
            return Ok(plain_error(
                StatusCode::BAD_REQUEST,
                "invalid link_all_devices value",
            ));
        }
    };

    let paired_device_count = match state.db.list_devices().await {
        Ok(devices) => devices.len(),
        Err(err) => {
            tracing::error!(error = %err, "failed loading devices for link submission");
            return Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ));
        }
    };

    let Some(linker) = &state.account_linker else {
        return Ok(render_html(
            StatusCode::SERVICE_UNAVAILABLE,
            &LinkTemplate {
                csrf_token: session.csrf_token(),
                error: Some("Google account linking is not configured on this server."),
                linker_available: false,
                paired_device_count,
            },
        ));
    };

    let Some(token) = oauth_token.filter(|t| !t.expose().trim().is_empty()) else {
        return Ok(render_html(
            StatusCode::BAD_REQUEST,
            &LinkTemplate {
                csrf_token: session.csrf_token(),
                error: Some("Please paste a non-empty oauth_token cookie."),
                linker_available: true,
                paired_device_count,
            },
        ));
    };

    Ok(match linker.link_google(&token).await {
        Ok(account) => {
            tracing::info!(
                account_id = account.id,
                "linked Google account via admin web UI"
            );
            if grant_all_devices {
                match state.db.link_account_to_all_devices(account.id).await {
                    Ok(linked_devices) => {
                        tracing::info!(
                            account_id = account.id,
                            linked_devices,
                            "granted existing paired TVs access to newly linked account"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            account_id = account.id,
                            error = %err,
                            "failed granting existing paired TVs access to newly linked account"
                        );
                    }
                }
            }
            let flash_location = if let Some(worker) = &state.sync_worker {
                match worker.trigger_account_after_relink(account.id).await {
                    Ok(TriggerOutcome::Started) => "/?msg=account_linked",
                    Ok(TriggerOutcome::Queued) => {
                        tracing::info!(
                            account_id = account.id,
                            "queued post-relink sync behind in-flight account sync"
                        );
                        "/?msg=account_linked_sync_queued"
                    }
                    Ok(TriggerOutcome::AlreadyRunning) => {
                        tracing::info!(
                            account_id = account.id,
                            "post-link sync skipped: already running"
                        );
                        "/?msg=account_linked_sync_running"
                    }
                    Ok(TriggerOutcome::Busy) => {
                        tracing::info!(
                            account_id = account.id,
                            "post-link sync skipped: worker busy"
                        );
                        "/?msg=account_linked_sync_busy"
                    }
                    Ok(TriggerOutcome::ShuttingDown) => {
                        tracing::info!(
                            account_id = account.id,
                            "post-link sync skipped: server shutting down"
                        );
                        "/?msg=account_linked_shutting_down"
                    }
                    Err(err) => {
                        tracing::warn!(
                            account_id = account.id,
                            error = %err,
                            "failed to trigger initial sync after web link"
                        );
                        "/?msg=account_linked_sync_failed"
                    }
                }
            } else {
                "/?msg=account_linked_no_sync"
            };
            redirect_see_other(flash_location)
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
                | AppError::Forbidden(_)
                | AppError::Unauthorized(_)
                | AppError::NotFound
                | AppError::MethodNotAllowed
                | AppError::PayloadTooLarge(_)
                | AppError::UnsupportedMediaType(_)
                | AppError::SyncConflict
                | AppError::SyncTokenRejected(_)
                | AppError::Cancelled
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
                    paired_device_count,
                },
            )
        }
    })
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
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    let user_code = form.take_unique("user_code")?;
    let device_name = form.take_unique("device_name")?;
    let raw_account_ids = form.take_all("account_id");
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    let accounts = match load_pair_account_options(&state.db).await {
        Ok(a) => a,
        Err(err) => {
            tracing::error!(error = %err, "failed loading accounts for pair approval");
            return Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ));
        }
    };
    let valid_ids: HashSet<i64> = accounts.iter().map(|a| a.id).collect();

    let mut selected_account_ids = Vec::with_capacity(raw_account_ids.len());
    for raw_id in &raw_account_ids {
        let Ok(id) = raw_id.trim().parse::<i64>() else {
            return Ok(render_html(
                StatusCode::BAD_REQUEST,
                &PairTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some("Invalid account selection."),
                    prefill_code: sanitize_prefill_code(user_code.as_deref()),
                    device_name: device_name.unwrap_or_else(|| "Lumen TV".to_string()),
                    accounts,
                },
            ));
        };
        if !valid_ids.contains(&id) {
            return Ok(render_html(
                StatusCode::BAD_REQUEST,
                &PairTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some("Selected account does not exist."),
                    prefill_code: sanitize_prefill_code(user_code.as_deref()),
                    device_name: device_name.unwrap_or_else(|| "Lumen TV".to_string()),
                    accounts,
                },
            ));
        }
        selected_account_ids.push(id);
    }

    let code_str = user_code.unwrap_or_default();
    let name_str = device_name.unwrap_or_else(|| "Lumen TV".to_string());
    if code_str.trim().is_empty() {
        return Ok(render_html(
            StatusCode::BAD_REQUEST,
            &PairTemplate {
                csrf_token: session.csrf_token(),
                error: Some("Enter the 8-character code displayed on your TV."),
                prefill_code: String::new(),
                device_name: name_str,
                accounts,
            },
        ));
    }

    let now_ms = state.clock.now_ms();
    Ok(
        match state
            .db
            .approve_pairing(&code_str, &name_str, &selected_account_ids, now_ms)
            .await
        {
            Ok(device) => {
                tracing::info!(
                    device_id = device.id,
                    "approved TV pairing via admin web UI"
                );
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
                    AppError::BadRequest(_) => {
                        (StatusCode::BAD_REQUEST, "Invalid pairing request.")
                    }
                    AppError::Config(_)
                    | AppError::Db(_)
                    | AppError::Migrate(_)
                    | AppError::Io(_)
                    | AppError::Crypto(_)
                    | AppError::Forbidden(_)
                    | AppError::Unauthorized(_)
                    | AppError::MethodNotAllowed
                    | AppError::PayloadTooLarge(_)
                    | AppError::UnsupportedMediaType(_)
                    | AppError::NeedsRelink
                    | AppError::SyncConflict
                    | AppError::SyncTokenRejected(_)
                    | AppError::Cancelled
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
        },
    )
}

async fn get_device_accounts(
    State(state): State<AppState>,
    session: AdminSession,
    Path(device_id): Path<i64>,
) -> Response {
    let device = match state.db.get_device(device_id).await {
        Ok(Some(dev)) => dev,
        Ok(None) => return plain_error(StatusCode::NOT_FOUND, "device not found"),
        Err(err) => {
            tracing::error!(device_id, error = %err, "failed loading device for accounts page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let accounts = match load_device_account_options(&state.db, device_id).await {
        Ok(opts) => opts,
        Err(err) => {
            tracing::error!(device_id, error = %err, "failed loading accounts for device page");
            return plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    render_html(
        StatusCode::OK,
        &DeviceAccountsTemplate {
            csrf_token: session.csrf_token(),
            error: None,
            device_id: device.id,
            device_name: device.name,
            accounts,
        },
    )
}

async fn post_device_accounts(
    State(state): State<AppState>,
    session: AdminSession,
    Path(device_id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    let raw_account_ids = form.take_all("account_id");
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    let device = match state.db.get_device(device_id).await {
        Ok(Some(dev)) => dev,
        Ok(None) => return Ok(plain_error(StatusCode::NOT_FOUND, "device not found")),
        Err(err) => {
            tracing::error!(device_id, error = %err, "failed loading device for account update");
            return Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ));
        }
    };
    let accounts = match load_device_account_options(&state.db, device_id).await {
        Ok(opts) => opts,
        Err(err) => {
            tracing::error!(device_id, error = %err, "failed loading accounts for device update");
            return Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ));
        }
    };
    let valid_ids: HashSet<i64> = accounts.iter().map(|a| a.id).collect();
    let mut selected_account_ids = Vec::with_capacity(raw_account_ids.len());
    for raw_id in &raw_account_ids {
        let Ok(id) = raw_id.trim().parse::<i64>() else {
            return Ok(render_html(
                StatusCode::BAD_REQUEST,
                &DeviceAccountsTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some("Invalid account selection."),
                    device_id: device.id,
                    device_name: device.name,
                    accounts,
                },
            ));
        };
        if !valid_ids.contains(&id) {
            return Ok(render_html(
                StatusCode::BAD_REQUEST,
                &DeviceAccountsTemplate {
                    csrf_token: session.csrf_token(),
                    error: Some("Selected account does not exist."),
                    device_id: device.id,
                    device_name: device.name,
                    accounts,
                },
            ));
        }
        selected_account_ids.push(id);
    }

    match state
        .db
        .set_device_accounts(device_id, &selected_account_ids)
        .await
    {
        Ok(()) => {
            tracing::info!(
                device_id,
                account_count = selected_account_ids.len(),
                "updated device accounts via admin web UI"
            );
            Ok(redirect_see_other("/?msg=device_accounts_updated"))
        }
        Err(AppError::NotFound) => Ok(plain_error(StatusCode::NOT_FOUND, "device not found")),
        Err(err) => {
            tracing::error!(device_id, error = %err, "failed updating device accounts via web");
            Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ))
        }
    }
}

async fn post_device_revoke(
    State(state): State<AppState>,
    session: AdminSession,
    Path(device_id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    match state.db.revoke_device(device_id).await {
        Ok(true) => {
            tracing::info!(device_id, "revoked TV device via admin web UI");
            Ok(redirect_see_other("/?msg=device_revoked"))
        }
        Ok(false) => Ok(plain_error(StatusCode::NOT_FOUND, "device not found")),
        Err(err) => {
            tracing::error!(device_id, error = %err, "failed revoking device via web");
            Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ))
        }
    }
}

async fn post_account_unlink(
    State(state): State<AppState>,
    session: AdminSession,
    Path(account_id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    match state.db.delete_account(account_id).await {
        Ok(Some(deleted)) => {
            if let Some(auth_cache) = &state.auth_cache {
                auth_cache.invalidate_account(account_id);
            }
            if let Some(worker) = &state.sync_worker {
                worker.forget_account(account_id);
            }
            let purged = state.cache.purge_files(&deleted.purged_cache_files).await;
            if let Err(err) = state.cache.gc().await {
                tracing::warn!(
                    account_id,
                    error = %err,
                    "cache gc after account unlink failed"
                );
            }
            tracing::info!(
                account_id,
                purged_cache_files = purged,
                "unlinked Google account via admin web UI"
            );
            Ok(redirect_see_other("/?msg=account_unlinked"))
        }
        Ok(None) => Ok(plain_error(StatusCode::NOT_FOUND, "account not found")),
        Err(err) => {
            tracing::error!(account_id, error = %err, "failed unlinking account via web");
            Ok(plain_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error",
            ))
        }
    }
}

async fn post_sync(
    State(state): State<AppState>,
    session: AdminSession,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    check_authenticated_post_request(&headers)?;
    let mut form = FormFields::parse(&body)?;
    let csrf = form.take_secret("csrf_token")?;
    let account_id_raw = form.take_unique("account_id")?;
    let mode_raw = form.take_unique("mode")?;
    form.finish()?;
    if !session.verify_csrf(csrf.as_ref()) {
        return Ok(csrf_forbidden());
    }

    let full_resync = match mode_raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("delta") => false,
        Some("full") => true,
        Some(_) => return Ok(plain_error(StatusCode::BAD_REQUEST, "invalid sync mode")),
    };
    let started_msg = if full_resync {
        "/?msg=resync_started"
    } else {
        "/?msg=sync_started"
    };

    let Some(worker) = &state.sync_worker else {
        return Ok(redirect_see_other("/?msg=sync_unavailable"));
    };

    Ok(
        match account_id_raw
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_id) => {
                let Ok(account_id) = raw_id.parse::<i64>() else {
                    return Ok(plain_error(StatusCode::BAD_REQUEST, "invalid account_id"));
                };
                let outcome = if full_resync {
                    worker.trigger_account_resync(account_id).await
                } else {
                    worker.trigger_account(account_id).await
                };
                match outcome {
                    Ok(TriggerOutcome::Started | TriggerOutcome::Queued) => {
                        redirect_see_other(started_msg)
                    }
                    Ok(TriggerOutcome::AlreadyRunning) => {
                        redirect_see_other("/?msg=sync_already_running")
                    }
                    Ok(TriggerOutcome::Busy) => redirect_see_other("/?msg=sync_busy"),
                    Ok(TriggerOutcome::ShuttingDown) => {
                        redirect_see_other("/?msg=sync_shutting_down")
                    }
                    Err(AppError::NotFound) => {
                        plain_error(StatusCode::NOT_FOUND, "account not found")
                    }
                    Err(err) => {
                        tracing::error!(account_id, error = %err, "web sync trigger failed");
                        plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
                    }
                }
            }
            None => {
                let outcome = if full_resync {
                    worker.trigger_all_eligible_resync().await
                } else {
                    worker.trigger_all_eligible().await
                };
                match outcome {
                    Ok(summary) if summary.shutting_down => {
                        redirect_see_other("/?msg=sync_shutting_down")
                    }
                    Ok(summary) if summary.started > 0 => redirect_see_other(started_msg),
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
                }
            }
        },
    )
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

async fn load_device_account_options(
    db: &Db,
    device_id: i64,
) -> AppResult<Vec<DeviceAccountOption>> {
    let accounts = db.list_accounts().await?;
    let linked_ids: HashSet<i64> = db
        .device_accounts(device_id)
        .await?
        .into_iter()
        .map(|a| a.id)
        .collect();
    Ok(accounts
        .into_iter()
        .map(|a| DeviceAccountOption {
            id: a.id,
            email: a.email.unwrap_or_else(|| format!("account #{}", a.id)),
            provider: a.provider.as_str(),
            linked: linked_ids.contains(&a.id),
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

#[must_use = "call finish() to reject unknown form fields"]
struct FormFields {
    fields: HashMap<String, Vec<Zeroizing<String>>>,
}

impl FormFields {
    /// Parse an `application/x-www-form-urlencoded` body, capping the total
    /// number of `key=value` pairs at [`MAX_FORM_FIELDS`]. Overall body size is
    /// enforced by `DefaultBodyLimit` on [`web_router`].
    fn parse(body: &Bytes) -> Result<Self, Response> {
        let mut fields: HashMap<String, Vec<Zeroizing<String>>> = HashMap::new();
        for (count, (k, v)) in form_urlencoded::parse(body).enumerate() {
            if count >= MAX_FORM_FIELDS {
                return Err(plain_error(StatusCode::BAD_REQUEST, "too many form fields"));
            }
            fields
                .entry(k.into_owned())
                .or_default()
                .push(Zeroizing::new(v.into_owned()));
        }
        Ok(Self { fields })
    }

    fn take_raw_unique(
        &mut self,
        name: &'static str,
    ) -> Result<Option<Zeroizing<String>>, Response> {
        let Some(mut vals) = self.fields.remove(name) else {
            return Ok(None);
        };
        if vals.len() > 1 {
            return Err(plain_error(
                StatusCode::BAD_REQUEST,
                format!("duplicate field: {name}"),
            ));
        }
        Ok(vals.pop())
    }

    fn take_unique(&mut self, name: &'static str) -> Result<Option<String>, Response> {
        Ok(self.take_raw_unique(name)?.map(|v| v.as_str().to_owned()))
    }

    fn take_secret(&mut self, name: &'static str) -> Result<Option<SecretText>, Response> {
        Ok(self
            .take_raw_unique(name)?
            .map(|v| SecretText::new(v.as_str())))
    }

    fn take_all(&mut self, name: &str) -> Vec<String> {
        self.fields
            .remove(name)
            .map(|vals| vals.into_iter().map(|v| v.as_str().to_owned()).collect())
            .unwrap_or_default()
    }

    fn finish(self) -> Result<(), Response> {
        if !self.fields.is_empty() {
            return Err(plain_error(StatusCode::BAD_REQUEST, "unknown form field"));
        }
        Ok(())
    }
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

fn plain_error(status: StatusCode, msg: impl Into<Cow<'static, str>>) -> Response {
    let mut resp = (status, msg.into()).into_response();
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
        let auth = AdminAuth::from_master_key(&master, SecretText::new("super-secret-pw"))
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
        let dbg_session = format!("{verified:?}");
        assert!(!dbg_session.contains(issued.csrf_token.expose()));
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
        let limiter = AdminLoginRateLimiter::with_limits(3, 5, 60_000);
        let t0 = 1_000_000;
        let ip_a = IpAddr::from([192, 168, 1, 10]);
        let ip_b = IpAddr::from([192, 168, 1, 20]);
        let ip_c = IpAddr::from([192, 168, 1, 30]);

        for i in 0..3 {
            let guard = limiter.try_acquire(ip_a, t0 + i * 1000).expect("allowed");
            guard.record_failure();
        }
        let wait = limiter.try_acquire(ip_a, t0 + 5000).expect_err("locked");
        assert!((55..=56).contains(&wait));

        // Another IP is NOT locked out when ip_a hits its per-IP limit.
        let ok_guard = limiter
            .try_acquire(ip_b, t0 + 5000)
            .expect("other IP unaffected");
        ok_guard.record_success();

        // Successful login from ip_b cleared its slot without wiping ip_a's
        // failures from the global backstop (still 3). Two more failures from
        // ip_b hit the global backstop of 5.
        limiter
            .try_acquire(ip_b, t0 + 6000)
            .expect("global 4")
            .record_failure();
        limiter
            .try_acquire(ip_b, t0 + 7000)
            .expect("global 5")
            .record_failure();
        let global_wait = limiter
            .try_acquire(ip_c, t0 + 8000)
            .expect_err("global backstop");
        assert!((52..=53).contains(&global_wait));

        // Window expiry frees both ip_a and global slots.
        limiter
            .try_acquire(ip_a, t0 + 60_000)
            .expect("window expired")
            .record_success();
    }

    #[test]
    fn session_revocation_invalidates_cookie_and_epoch_fallback_bounds_memory() {
        let master = MasterKey::generate().expect("master");
        let auth = AdminAuth::from_master_key(&master, SecretText::new("pw-revoke"))
            .with_session_ttl(3600);
        let now = 1_700_000_000;

        let s1 = auth.issue_session(now).expect("s1");
        let s2 = auth.issue_session(now).expect("s2");
        let v1 = auth
            .verify_session(s1.cookie_value.expose(), now + 10)
            .expect("v1 valid");
        auth.revoke_session(&v1, now + 10).expect("revoke s1");

        // Revoked session is rejected immediately; sibling session stays valid.
        assert!(matches!(
            auth.inspect_session(s1.cookie_value.expose(), now + 11),
            SessionStatus::Revoked
        ));
        assert!(
            auth.verify_session(s1.cookie_value.expose(), now + 11)
                .is_none()
        );
        assert!(
            auth.verify_session(s2.cookie_value.expose(), now + 11)
                .is_some()
        );

        // Filling the revocation set past MAX_REVOKED_SESSIONS bumps the epoch
        // and clears the map without resurrecting previously revoked cookies.
        for i in 0..MAX_REVOKED_SESSIONS {
            let issued = auth
                .issue_session(now + i64::try_from(i).unwrap())
                .expect("issue");
            let verified = auth
                .verify_session(
                    issued.cookie_value.expose(),
                    now + i64::try_from(i).unwrap(),
                )
                .expect("valid");
            auth.revoke_session(&verified, now + i64::try_from(i).unwrap())
                .expect("revoke");
        }
        assert!(
            auth.revocations.lock().unwrap().revoked.len() <= MAX_REVOKED_SESSIONS,
            "revocation map must remain bounded"
        );
        assert!(
            auth.revocations.lock().unwrap().epoch >= 1,
            "epoch must bump when revocation cap is exceeded"
        );
        assert!(matches!(
            auth.inspect_session(s1.cookie_value.expose(), now + 2000),
            SessionStatus::Revoked
        ));
        // Newly issued session on the bumped epoch works normally.
        let fresh = auth.issue_session(now + 2000).expect("fresh");
        assert!(
            auth.verify_session(fresh.cookie_value.expose(), now + 2001)
                .is_some()
        );
    }

    #[test]
    fn format_bytes_and_age() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.0 MiB");
        assert_eq!(format_age(100_000, 70_000), "just now");
        assert_eq!(format_age(200_000, 20_000), "3m ago");
    }

    #[test]
    fn post_link_flash_codes_map_to_expected_kinds() {
        assert_eq!(
            flash_message(Some("account_linked")).map(|(k, _)| k),
            Some(FlashKind::Ok)
        );
        assert_eq!(
            flash_message(Some("account_linked_sync_queued")).map(|(k, _)| k),
            Some(FlashKind::Ok)
        );
        for warn_code in [
            "account_linked_sync_running",
            "account_linked_sync_busy",
            "account_linked_shutting_down",
            "account_linked_sync_failed",
            "account_linked_no_sync",
        ] {
            let (kind, msg) = flash_message(Some(warn_code)).expect(warn_code);
            assert_eq!(kind, FlashKind::Warn, "code={warn_code}");
            assert!(
                !msg.contains("background sync triggered"),
                "warning flash must not falsely claim sync was triggered: {msg}"
            );
        }
    }

    #[test]
    fn form_fields_extracts_unique_secret_multi_and_rejects_duplicates_unknown_and_cap() {
        let mut form = FormFields::parse(&Bytes::from_static(
            b"csrf_token=tok1&user_code=ABCD-EFGH&account_id=1&account_id=2",
        ))
        .expect("parse valid form");
        assert_eq!(
            form.take_secret("csrf_token")
                .expect("csrf")
                .expect("some")
                .expose(),
            "tok1"
        );
        assert_eq!(
            form.take_unique("user_code").expect("code").as_deref(),
            Some("ABCD-EFGH")
        );
        assert_eq!(form.take_all("account_id"), vec!["1", "2"]);
        form.finish().expect("no leftover fields");

        // Duplicate unique/secret fields -> 400 Bad Request.
        let mut dup =
            FormFields::parse(&Bytes::from_static(b"password=a&password=b")).expect("parse dup");
        let dup_resp = dup
            .take_secret("password")
            .expect_err("duplicate password must fail");
        assert_eq!(dup_resp.status(), StatusCode::BAD_REQUEST);

        // Unknown leftover field -> 400 Bad Request from finish().
        let mut extra =
            FormFields::parse(&Bytes::from_static(b"csrf_token=tok&smuggled=1")).expect("parse");
        let _ = extra.take_secret("csrf_token").expect("csrf");
        let extra_resp = extra.finish().expect_err("unknown field must fail");
        assert_eq!(extra_resp.status(), StatusCode::BAD_REQUEST);

        // Field count above MAX_FORM_FIELDS -> 400 Bad Request.
        let too_many = (0..=MAX_FORM_FIELDS)
            .map(|i| format!("k{i}=v"))
            .collect::<Vec<_>>()
            .join("&");
        let cap_resp = FormFields::parse(&Bytes::from(too_many))
            .err()
            .expect("over field cap must fail");
        assert_eq!(cap_resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn session_set_cookie_header_builds_set_and_clear_headers() {
        let set = session_set_cookie_header("signed-val", 3600).expect("set cookie");
        assert_eq!(
            set.to_str().expect("str"),
            format!(
                "{SESSION_COOKIE_NAME}=signed-val; HttpOnly; SameSite=Lax; Path=/; Max-Age=3600"
            )
        );
        let clear = session_set_cookie_header("", 0).expect("clear cookie");
        assert_eq!(
            clear.to_str().expect("str"),
            format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
        );
    }
}
