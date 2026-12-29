//! Admin authentication: signed expiring session cookies, constant-time
//! password verification, session revocation, and Google account linking.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::extract::FromRequestParts;
use axum::http::header::COOKIE;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

use crate::crypto::{HmacKey, MasterKey, SecretText, random_token, sha256_hex};
use crate::db::Db;
use crate::db::accounts::Account;
use crate::error::{AppError, AppResult};
use crate::http::AppState;
use crate::providers::amazon::api::AmazonApi;
use crate::providers::amazon::link_amazon_account;
use crate::providers::google::auth::GoogleAuth;
use crate::providers::google::{GoogleAuthCache, link_google_account};

use super::response::{plain_error, redirect_see_other, render_disabled};

/// Session cookie name.
pub const SESSION_COOKIE_NAME: &str = "lumen_session";
/// Default admin session lifetime: 12 hours.
pub const DEFAULT_SESSION_TTL_SECS: u64 = 12 * 3600;
/// Maximum length accepted for a session cookie value before verification.
const MAX_SESSION_COOKIE_LEN: usize = 256;
/// Maximum number of `lumen_session` cookie values inspected per request.
const MAX_SESSION_COOKIES_INSPECTED: usize = 16;
/// Maximum tolerated forward clock skew for session `iat` (seconds).
const MAX_CLOCK_SKEW_SECS: i64 = 60;
/// Maximum individually revoked session IDs held in memory before falling back
/// to a session epoch bump (bounds memory without resurrecting revoked cookies).
pub const MAX_REVOKED_SESSIONS: usize = 1024;
const SESSION_VERSION: &str = "v1";

/// Consumer-owned port for linking photo accounts (`rust-advanced-patterns` #15).
/// Allows HTTP tests to inject a fake.
#[async_trait]
pub trait AccountLinker: Send + Sync {
    async fn link_google(&self, oauth_token: &SecretText) -> AppResult<Account>;

    async fn link_amazon(
        &self,
        _email: &str,
        _cookies: &SecretText,
        _tld: Option<&str>,
    ) -> AppResult<Account> {
        Err(AppError::BadRequest(
            "Amazon account linking is not configured on this server".to_string(),
        ))
    }
}

/// Production [`AccountLinker`] backed by [`GoogleAuth`], [`AmazonApi`], and [`Db`].
pub struct GoogleAccountLinker {
    db: Db,
    master_key: Arc<MasterKey>,
    auth: GoogleAuth,
    auth_cache: Option<Arc<GoogleAuthCache>>,
    amazon_api: Option<AmazonApi>,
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
            amazon_api: None,
        }
    }

    #[must_use = "builder returns a new linker with Amazon support enabled"]
    pub fn with_amazon_api(mut self, amazon_api: AmazonApi) -> Self {
        self.amazon_api = Some(amazon_api);
        self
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

    async fn link_amazon(
        &self,
        email: &str,
        cookies: &SecretText,
        tld: Option<&str>,
    ) -> AppResult<Account> {
        let Some(api) = &self.amazon_api else {
            return Err(AppError::BadRequest(
                "Amazon account linking is not configured on this server".to_string(),
            ));
        };
        link_amazon_account(&self.db, &self.master_key, api, email, cookies, tld).await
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
    /// `password`, mixed with a fresh random per-process salt, so rotating
    /// `LUMEN_ADMIN_PASSWORD` invalidates all prior sessions immediately and
    /// a server restart invalidates every session issued before it — in
    /// particular a session revoked before the restart cannot be resurrected
    /// by it (revocations are held only in memory). The salt is not stored:
    /// it is folded into `signing_key` and dropped.
    pub fn from_master_key(master_key: &MasterKey, password: SecretText) -> AppResult<Self> {
        let pw_hash = sha256_hex(password.expose().as_bytes());
        let salt = random_token(32)?;
        let context = format!("lumen-tv:admin-session:v2|{pw_hash}|{}", salt.expose());
        let signing_key = master_key.derive_hmac_key(context.as_bytes());
        Ok(Self {
            password,
            signing_key: Arc::new(signing_key),
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            revocations: Arc::new(Mutex::new(RevocationState::default())),
        })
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

    #[cfg(test)]
    pub(super) fn revocation_count(&self) -> usize {
        self.revocations
            .lock()
            .expect("revocation lock")
            .revoked
            .len()
    }

    #[cfg(test)]
    pub(super) fn session_epoch(&self) -> u64 {
        self.revocations.lock().expect("revocation lock").epoch
    }
}

pub(super) fn now_secs(state: &AppState) -> i64 {
    state.clock.now_ms() / 1000
}

pub(super) fn extract_session_cookies(headers: &HeaderMap) -> impl Iterator<Item = &str> {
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
pub(super) fn inspect_session_cookies(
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

/// Closed allowlist of post-login redirect targets (prevents open redirects).
pub(super) fn sanitize_next_path(raw: Option<&str>) -> Option<&'static str> {
    match raw.map(str::trim) {
        Some("/") => Some("/"),
        Some("/pair") => Some("/pair"),
        Some("/link") => Some("/link"),
        Some("/settings") => Some("/settings"),
        _ => None,
    }
}

pub(super) fn session_set_cookie_header(value: &str, max_age_secs: u64) -> Option<HeaderValue> {
    let header = Zeroizing::new(format!(
        "{SESSION_COOKIE_NAME}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}"
    ));
    HeaderValue::from_str(&header).ok()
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
