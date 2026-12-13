//! Google account auth: EmbeddedSetup `oauth_token` -> master token ->
//! Photos bearer token.
//!
//! Transcribed from gotohp `core/googleauth.go` / `core/api.go` and gpmc
//! `gpmc/api.py` (see PLAN.md "Reference sources") and verified live by the
//! Step 0 spike.
//!
//! Rules that are load-bearing:
//! - The `oauth_token` cookie is **single-use**: the exchange is never
//!   retried, and callers must persist the master token immediately.
//! - Google reports auth failures as a non-2xx status **with**
//!   `Error=<code>` in the form-encoded body; the body code is the
//!   authoritative signal, not the status.
//! - No redirects are followed on auth endpoints and response bodies are
//!   capped at 64 KiB, so a hijacked/redirected response cannot smuggle a
//!   token or exhaust memory.
//! - Bearer refresh is single-flight per account: the mutex is held across
//!   the mint, so N concurrent callers share exactly one upstream request.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::crypto::SecretText;
use crate::error::AppError;

/// POST target for the EmbeddedSetup `oauth_token` exchange.
const EMBEDDED_SETUP_AUTH_ENDPOINT: &str = "https://android.clients.google.com/auth";
/// POST target for minting a Photos bearer token from a master token.
const BEARER_ENDPOINT: &str = "https://android.googleapis.com/auth";

const GOOGLE_PLAY_SERVICES_SIG: &str = "38918a453d07199354f8b19af05ec6562ced5788";
const GOOGLE_PHOTOS_PACKAGE: &str = "com.google.android.apps.photos";
const GOOGLE_PHOTOS_SIG: &str = "24bb24c05e47e0aefa68a58a766179d9b613a600";
const GOOGLE_PHOTOS_SERVICE: &str = "oauth2:openid https://www.googleapis.com/auth/mobileapps.native https://www.googleapis.com/auth/photos.native";
const AUTH_USER_AGENT: &str = "GoogleAuth/1.4 (Pixel XL PQ2A.190205.001); gzip";

/// Auth responses are tiny `key=value` documents; anything bigger is wrong.
const MAX_AUTH_BODY: usize = 64 * 1024;
/// Maximum length kept for an unknown upstream `Error=` code.
const MAX_ERROR_CODE_LEN: usize = 64;
/// Treat a bearer as stale this long before its nominal expiry.
const EXPIRY_SKEW_SECS: i64 = 60;

/// Failure modes of the Google auth endpoints. `BadAuthentication` and
/// `NeedsBrowser` are the two codes that mean "this account must be
/// relinked"; everything else is an upstream/transient problem.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error(
        "Google rejected the credential (BadAuthentication); obtain a fresh oauth_token and relink"
    )]
    BadAuthentication,
    #[error("Google requires a fresh sign-in (NeedsBrowser); relink the account")]
    NeedsBrowser,
    #[error("Google rejected the device verification data (MissingDroidguard)")]
    MissingDroidguard,
    #[error("Google authentication failed with error code {0}")]
    OtherCode(String),
    #[error("Google auth endpoint returned HTTP {0} without an error code")]
    Http(u16),
    #[error("Google auth response malformed: {0}")]
    Malformed(&'static str),
    #[error("Google auth response exceeded the {MAX_AUTH_BODY}-byte cap")]
    TooLarge,
    #[error("Google auth request failed: {0}")]
    Transport(String),
}

impl AuthError {
    /// True when the stored credential is dead and only a relink helps.
    pub fn is_relink(&self) -> bool {
        matches!(self, Self::BadAuthentication | Self::NeedsBrowser)
    }
}

impl From<AuthError> for AppError {
    fn from(e: AuthError) -> Self {
        if e.is_relink() {
            Self::NeedsRelink
        } else {
            Self::Upstream(e.to_string())
        }
    }
}

pub type AuthResult<T> = Result<T, AuthError>;

/// Auth endpoint URLs; configurable so tests can point at wiremock.
#[derive(Debug, Clone)]
pub struct AuthEndpoints {
    pub embedded_setup: String,
    pub bearer: String,
}

impl Default for AuthEndpoints {
    fn default() -> Self {
        Self {
            embedded_setup: EMBEDDED_SETUP_AUTH_ENDPOINT.to_string(),
            bearer: BEARER_ENDPOINT.to_string(),
        }
    }
}

impl AuthEndpoints {
    /// `<base>/embedded` + `<base>/bearer` — for tests.
    pub fn under_base(base: &str) -> Self {
        let base = base.trim_end_matches('/');
        Self {
            embedded_setup: format!("{base}/embedded"),
            bearer: format!("{base}/bearer"),
        }
    }
}

/// Result of the one-shot `oauth_token` exchange: who the account is and
/// the long-lived master token to persist (encrypted).
pub struct MasterCredential {
    pub email: String,
    pub master_token: SecretText,
}

impl fmt::Debug for MasterCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterCredential")
            .field("email", &self.email)
            .field("master_token", &self.master_token)
            .finish()
    }
}

/// A minted Photos bearer token and its absolute expiry (unix seconds).
#[derive(Clone)]
pub struct BearerToken {
    pub token: SecretText,
    pub expiry_unix: i64,
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BearerToken")
            .field("token", &self.token)
            .field("expiry_unix", &self.expiry_unix)
            .finish()
    }
}

impl BearerToken {
    fn is_fresh(&self, now_unix: i64) -> bool {
        self.expiry_unix > now_unix.saturating_add(EXPIRY_SKEW_SECS)
    }
}

fn now_unix() -> i64 {
    // SystemTime before the epoch is not reachable in practice; fall back
    // to 0 (every token looks expired, refresh proceeds) rather than panic.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Generate a fresh Android ID (16 lowercase hex chars) for an EmbeddedSetup
/// token exchange. Persisted alongside the master token issued for it so every
/// subsequent bearer mint presents the exact device ID used at exchange time.
pub fn generate_android_id() -> Result<String, AppError> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).map_err(|_| AppError::Crypto("rng failure"))?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

/// Build the HTTP client for auth calls: no redirects, 5s connect, 30s
/// total (PLAN.md resilience defaults).
pub fn http_client() -> Result<reqwest::Client, AppError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| AppError::Internal(format!("failed to build HTTP client: {e}")))
}

/// Stateless Google auth calls. Hold one per process; per-account bearer
/// caching lives in [`AccountAuth`].
#[derive(Clone)]
pub struct GoogleAuth {
    client: reqwest::Client,
    endpoints: AuthEndpoints,
}

impl GoogleAuth {
    pub fn new() -> Result<Self, AppError> {
        Ok(Self {
            client: http_client()?,
            endpoints: AuthEndpoints::default(),
        })
    }

    pub fn with_parts(client: reqwest::Client, endpoints: AuthEndpoints) -> Self {
        Self { client, endpoints }
    }

    /// Exchange a single-use EmbeddedSetup `oauth_token` cookie for the
    /// account email + master token. **Never retried** anywhere: replaying
    /// a consumed cookie yields `BadAuthentication`.
    pub async fn exchange_oauth_token(
        &self,
        oauth_token: &SecretText,
        android_id: &str,
    ) -> AuthResult<MasterCredential> {
        let oauth_token = oauth_token.expose().trim();
        let oauth_token = oauth_token
            .strip_prefix("oauth_token=")
            .unwrap_or(oauth_token);
        if !(16..=8192).contains(&oauth_token.len()) || oauth_token.contains(['\r', '\n']) {
            return Err(AuthError::Malformed(
                "oauth_token looks invalid (expected the oauth_token cookie value, 16..=8192 chars)",
            ));
        }
        let form: &[(&str, &str)] = &[
            ("accountType", "HOSTED_OR_GOOGLE"),
            ("Email", "oauth-token@example.com"),
            ("has_permission", "1"),
            ("add_account", "1"),
            ("ACCESS_TOKEN", "1"),
            ("Token", oauth_token),
            ("service", "ac2dm"),
            ("source", "android"),
            ("androidId", android_id),
            ("device_country", "us"),
            ("operatorCountry", "us"),
            ("lang", "en"),
            ("sdk_version", "17"),
            ("google_play_services_version", "240913000"),
            ("client_sig", GOOGLE_PLAY_SERVICES_SIG),
            ("callerSig", GOOGLE_PLAY_SERVICES_SIG),
            ("droidguard_results", "dummy123"),
        ];
        let body = self.post_form(&self.endpoints.embedded_setup, form).await?;
        parse_master(&body)
    }

    /// Mint a Photos bearer token from a stored master token.
    pub async fn mint_bearer(
        &self,
        email: &str,
        master_token: &SecretText,
        android_id: &str,
    ) -> AuthResult<BearerToken> {
        let form: &[(&str, &str)] = &[
            ("androidId", android_id),
            ("app", GOOGLE_PHOTOS_PACKAGE),
            ("callerPkg", GOOGLE_PHOTOS_PACKAGE),
            ("callerSig", GOOGLE_PHOTOS_SIG),
            ("client_sig", GOOGLE_PHOTOS_SIG),
            ("device_country", "us"),
            ("Email", email),
            ("google_play_services_version", "240913000"),
            ("lang", "en_US"),
            ("oauth2_foreground", "1"),
            ("operatorCountry", "us"),
            ("sdk_version", "33"),
            ("service", GOOGLE_PHOTOS_SERVICE),
            ("source", "android"),
            ("Token", master_token.expose()),
        ];
        let body = self.post_form(&self.endpoints.bearer, form).await?;
        parse_bearer(&body)
    }

    /// POST a form and return the zeroizing response body after verifying
    /// error status. An `Error=` field in the body wins over the HTTP status
    /// (Google sends 403 + `Error=BadAuthentication`); a non-2xx without a
    /// code — including a redirect we refused to follow — is an error, and any
    /// token fields in such a body are ignored.
    async fn post_form(&self, url: &str, form: &[(&str, &str)]) -> AuthResult<Zeroizing<Vec<u8>>> {
        let mut req = self
            .client
            .post(url)
            .header("User-Agent", AUTH_USER_AGENT)
            .form(form);
        // The bearer endpoint additionally binds the request to the device.
        if url == self.endpoints.bearer
            && let Some((_, android_id)) = form.iter().find(|(k, _)| *k == "androidId")
        {
            req = req
                .header("app", GOOGLE_PHOTOS_PACKAGE)
                .header("device", *android_id);
        }
        let mut resp = req
            .send()
            .await
            .map_err(|e| AuthError::Transport(e.to_string()))?;
        let status = resp.status();

        // Read with a hard cap into a zeroizing buffer so raw Token=/Auth=
        // bytes do not linger on the heap after parsing.
        let mut body = Zeroizing::new(Vec::with_capacity(1024));
        loop {
            let chunk = resp
                .chunk()
                .await
                .map_err(|e| AuthError::Transport(e.to_string()))?;
            let Some(chunk) = chunk else { break };
            if body.len().saturating_add(chunk.len()) > MAX_AUTH_BODY {
                return Err(AuthError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }

        if let Some(code_bytes) = find_kv_value(&body, b"Error").filter(|c| !c.is_empty()) {
            let code = String::from_utf8_lossy(code_bytes);
            return Err(map_google_error(&code));
        }
        if !status.is_success() {
            return Err(AuthError::Http(status.as_u16()));
        }
        Ok(body)
    }
}

/// Per-account bearer provider with in-memory caching and single-flight
/// refresh. The mutex is deliberately held across the mint: concurrent
/// callers wait and then reuse the fresh token instead of minting N times.
pub struct AccountAuth {
    auth: GoogleAuth,
    email: String,
    master_token: SecretText,
    android_id: String,
    cached: Mutex<Option<BearerToken>>,
}

impl AccountAuth {
    pub fn new(
        auth: GoogleAuth,
        email: String,
        master_token: SecretText,
        android_id: String,
    ) -> Self {
        Self {
            auth,
            email,
            master_token,
            android_id,
            cached: Mutex::new(None),
        }
    }

    pub fn email(&self) -> &str {
        &self.email
    }

    /// A fresh-enough bearer, minting (once, however many callers race)
    /// when the cache is empty or within the expiry skew.
    pub async fn bearer(&self) -> AuthResult<SecretText> {
        let mut guard = self.cached.lock().await;
        if let Some(cached) = guard.as_ref()
            && cached.is_fresh(now_unix())
        {
            return Ok(cached.token.clone());
        }
        let minted = self
            .auth
            .mint_bearer(&self.email, &self.master_token, &self.android_id)
            .await?;
        let token = minted.token.clone();
        *guard = Some(minted);
        Ok(token)
    }

    /// Refresh the bearer token after an upstream 401 on `failed_token`.
    ///
    /// Single-flight: if another caller already refreshed the cached token
    /// while we waited on the mutex (so the cached token is fresh and differs
    /// from `failed_token`), return it without minting again.
    pub async fn refresh(&self, failed_token: &SecretText) -> AuthResult<SecretText> {
        let mut guard = self.cached.lock().await;
        if let Some(cached) = guard.as_ref()
            && cached.is_fresh(now_unix())
            && !cached.token.ct_eq(failed_token)
        {
            return Ok(cached.token.clone());
        }
        let minted = self
            .auth
            .mint_bearer(&self.email, &self.master_token, &self.android_id)
            .await?;
        let token = minted.token.clone();
        *guard = Some(minted);
        Ok(token)
    }
}

fn kv_pairs(body: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    body.split(|&b| b == b'\n').filter_map(|line| {
        let trimmed = line.trim_ascii();
        let eq = trimmed.iter().position(|&b| b == b'=')?;
        let (k, rest) = trimmed.split_at(eq);
        let (_, v) = rest.split_first()?;
        Some((k, v))
    })
}

fn find_kv_value<'a>(body: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    kv_pairs(body)
        .filter_map(|(k, v)| (k == key).then_some(v))
        .last()
}

/// Sanitize an unknown upstream `Error=` code: truncate to `MAX_ERROR_CODE_LEN`
/// characters and replace anything outside `[A-Za-z0-9_.-]` with `_` so
/// untrusted remote text cannot inject control characters or arbitrary strings
/// into logs, `sync_state.last_error`, or the admin UI.
fn sanitize_error_code(raw: &str) -> String {
    raw.chars()
        .take(MAX_ERROR_CODE_LEN)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn map_google_error(code: &str) -> AuthError {
    match code {
        "BadAuthentication" => AuthError::BadAuthentication,
        "NeedsBrowser" => AuthError::NeedsBrowser,
        "MissingDroidguard" => AuthError::MissingDroidguard,
        other => {
            let sanitized = sanitize_error_code(other);
            tracing::warn!(
                error_code = %sanitized,
                raw_len = other.len(),
                "Google auth returned unknown error code"
            );
            AuthError::OtherCode(sanitized)
        }
    }
}

fn parse_master(body: &[u8]) -> AuthResult<MasterCredential> {
    let mut token: Option<&[u8]> = None;
    let mut email: Option<&[u8]> = None;
    for (k, v) in kv_pairs(body) {
        match k {
            b"Token" => token = Some(v),
            b"Email" => email = Some(v),
            _ => {}
        }
    }
    let master = token
        .and_then(|t| std::str::from_utf8(t).ok())
        .filter(|t| !t.is_empty())
        .ok_or(AuthError::Malformed(
            "response did not contain a master token (Token)",
        ))?;
    let email = email
        .and_then(|e| std::str::from_utf8(e).ok())
        .filter(|e| e.contains('@'))
        .ok_or(AuthError::Malformed(
            "response did not contain a valid account email (Email)",
        ))?;
    Ok(MasterCredential {
        email: email.to_string(),
        master_token: SecretText::new(master),
    })
}

fn parse_bearer(body: &[u8]) -> AuthResult<BearerToken> {
    let mut auth: Option<&[u8]> = None;
    let mut expiry: Option<&[u8]> = None;
    for (k, v) in kv_pairs(body) {
        match k {
            b"Auth" => auth = Some(v),
            b"Expiry" => expiry = Some(v),
            _ => {}
        }
    }
    let bearer = auth
        .and_then(|t| std::str::from_utf8(t).ok())
        .filter(|t| !t.is_empty())
        .ok_or(AuthError::Malformed("bearer response missing Auth"))?;
    let expiry: i64 = expiry
        .and_then(|e| std::str::from_utf8(e).ok())
        .ok_or(AuthError::Malformed("bearer response missing Expiry"))?
        .parse()
        .map_err(|_| AuthError::Malformed("bearer response Expiry not a unix timestamp"))?;
    Ok(BearerToken {
        token: SecretText::new(bearer),
        expiry_unix: expiry,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::routing::post;
    use tokio::net::TcpListener;
    use tokio::sync::{Barrier, Notify};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const FUTURE_EXPIRY: i64 = 4_102_444_800; // 2100-01-01

    async fn auth_for(server: &MockServer) -> GoogleAuth {
        GoogleAuth::with_parts(
            http_client().expect("client"),
            AuthEndpoints::under_base(&server.uri()),
        )
    }

    #[test]
    fn kv_body_and_error_mapping() {
        let raw = b"Token=abc\r\nEmail=a@b.c\n\nJunk\nExpiry=123\n";
        assert_eq!(find_kv_value(raw, b"Token"), Some(b"abc".as_slice()));
        assert_eq!(find_kv_value(raw, b"Expiry"), Some(b"123".as_slice()));
        assert_eq!(find_kv_value(raw, b"Missing"), None);
        assert_eq!(
            map_google_error("BadAuthentication"),
            AuthError::BadAuthentication
        );
        assert_eq!(map_google_error("NeedsBrowser"), AuthError::NeedsBrowser);
        assert!(AuthError::BadAuthentication.is_relink());
        assert!(!AuthError::MissingDroidguard.is_relink());
        assert_eq!(
            AppError::from(AuthError::NeedsBrowser).code(),
            "needs_relink"
        );
    }

    #[test]
    fn parse_master_requires_token_and_email() {
        let ok = parse_master(b"Token=m\nEmail=a@b.c\n").expect("ok");
        assert_eq!(ok.email, "a@b.c");
        assert_eq!(ok.master_token.expose(), "m");
        assert!(parse_master(b"Token=m\n").is_err());
        assert!(parse_master(b"Token=\nEmail=a@b.c\n").is_err());
        assert!(parse_bearer(b"Auth=b\nExpiry=soon\n").is_err());
        assert!(parse_bearer(b"Auth=\nExpiry=123\n").is_err());
        // Last duplicate key wins and unrelated non-UTF-8 lines do not break parsing.
        let dup = parse_master(b"Junk=\xff\xfe\nToken=old\nToken=new\nEmail=a@b.c\n").expect("dup");
        assert_eq!(dup.master_token.expose(), "new");
    }

    #[tokio::test]
    async fn exchange_success_returns_email_and_master() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/embedded"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("Token=master-123\nEmail=user@example.com\n"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let auth = auth_for(&server).await;
        let cred = auth
            .exchange_oauth_token(
                &SecretText::new("oauth_token=some-cookie-value-1234"),
                "0123456789abcdef",
            )
            .await
            .expect("exchange");
        assert_eq!(cred.email, "user@example.com");
        assert_eq!(cred.master_token.expose(), "master-123");
        server.verify().await;
    }

    #[tokio::test]
    async fn exchange_bad_authentication_maps_to_relink() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/embedded"))
            .respond_with(ResponseTemplate::new(403).set_body_string("Error=BadAuthentication\n"))
            .mount(&server)
            .await;
        let auth = auth_for(&server).await;
        let err = auth
            .exchange_oauth_token(
                &SecretText::new("some-cookie-value-1234"),
                "0123456789abcdef",
            )
            .await
            .expect_err("must fail");
        assert_eq!(err, AuthError::BadAuthentication);
    }

    #[tokio::test]
    async fn redirect_is_not_followed_and_body_token_ignored() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/embedded"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", "/embedded")
                    .set_body_string("Token=smuggled\nEmail=a@b.c\n"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let auth = auth_for(&server).await;
        let err = auth
            .exchange_oauth_token(
                &SecretText::new("some-cookie-value-1234"),
                "0123456789abcdef",
            )
            .await
            .expect_err("redirect must fail");
        assert_eq!(err, AuthError::Http(302));
        server.verify().await;
    }

    #[tokio::test]
    async fn oversize_auth_body_is_rejected() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/embedded"))
            .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(MAX_AUTH_BODY + 1)))
            .mount(&server)
            .await;
        let auth = auth_for(&server).await;
        let err = auth
            .exchange_oauth_token(
                &SecretText::new("some-cookie-value-1234"),
                "0123456789abcdef",
            )
            .await
            .expect_err("oversize must fail");
        assert_eq!(err, AuthError::TooLarge);
    }

    #[tokio::test]
    async fn bearer_needs_browser_maps_to_relink() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(ResponseTemplate::new(403).set_body_string("Error=NeedsBrowser\n"))
            .mount(&server)
            .await;
        let auth = auth_for(&server).await;
        let err = auth
            .mint_bearer("a@b.c", &SecretText::new("master"), "0123456789abcdef")
            .await
            .expect_err("must fail");
        assert_eq!(err, AuthError::NeedsBrowser);
    }

    fn bearer_mock(expiry: i64) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_string(format!("Auth=bearer-xyz\nExpiry={expiry}\n"))
    }

    /// Deterministic local `/bearer` server that pauses the single designated
    /// call (`gate_on_call`) behind a `Notify` pair so single-flight coalescing
    /// tests never rely on wall-clock sleeps. Any unexpected extra call
    /// completes immediately rather than deadlocking the test.
    struct GatedBearerServer {
        uri: String,
        calls: Arc<AtomicUsize>,
        entered: Arc<Notify>,
        release: Arc<Notify>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl GatedBearerServer {
        async fn start(responses: Vec<String>, gate_on_call: usize) -> Self {
            let calls = Arc::new(AtomicUsize::new(0));
            let entered = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let responses = Arc::new(responses);

            let app = Router::new().route(
                "/bearer",
                post({
                    let calls = Arc::clone(&calls);
                    let entered = Arc::clone(&entered);
                    let release = Arc::clone(&release);
                    let responses = Arc::clone(&responses);
                    move || {
                        let calls = Arc::clone(&calls);
                        let entered = Arc::clone(&entered);
                        let release = Arc::clone(&release);
                        let responses = Arc::clone(&responses);
                        async move {
                            let idx = calls.fetch_add(1, Ordering::SeqCst);
                            if idx == gate_on_call {
                                entered.notify_one();
                                release.notified().await;
                            }
                            responses
                                .get(idx)
                                .or_else(|| responses.last())
                                .cloned()
                                .unwrap_or_default()
                        }
                    }
                }),
            );

            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("local_addr");
            let handle = tokio::spawn(async move {
                drop(axum::serve(listener, app).await);
            });

            Self {
                uri: format!("http://{addr}"),
                calls,
                entered,
                release,
                handle,
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl Drop for GatedBearerServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    #[tokio::test]
    async fn concurrent_bearer_calls_mint_once() {
        let server = GatedBearerServer::start(
            vec![format!("Auth=bearer-xyz\nExpiry={FUTURE_EXPIRY}\n")],
            0,
        )
        .await;
        let auth = GoogleAuth::with_parts(
            http_client().expect("client"),
            AuthEndpoints::under_base(&server.uri),
        );
        let account = Arc::new(AccountAuth::new(
            auth,
            "a@b.c".to_string(),
            SecretText::new("master"),
            "0123456789abcdef".to_string(),
        ));

        // Start the first caller and wait until its mint request is in-flight
        // on the server (so it deterministically holds `account.cached`).
        let mut handles = Vec::new();
        {
            let account = Arc::clone(&account);
            handles.push(tokio::spawn(async move { account.bearer().await }));
        }
        server.entered.notified().await;

        // Queue 7 concurrent callers while the first mint is still in-flight.
        let started = Arc::new(Barrier::new(8));
        for _ in 0..7 {
            let account = Arc::clone(&account);
            let started = Arc::clone(&started);
            handles.push(tokio::spawn(async move {
                started.wait().await;
                account.bearer().await
            }));
        }
        started.wait().await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        // Release the in-flight mint and confirm every caller receives the
        // coalesced token from a single upstream request.
        server.release.notify_one();
        for h in handles {
            let token = h.await.expect("join").expect("bearer");
            assert_eq!(token.expose(), "bearer-xyz");
        }
        // Second wave is served from cache: still exactly one mint total.
        account.bearer().await.expect("cached bearer");
        assert_eq!(server.calls(), 1);
    }

    #[tokio::test]
    async fn expired_bearer_is_reminted() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(bearer_mock(1)) // expired in 1970
            .expect(2)
            .mount(&server)
            .await;
        let account = AccountAuth::new(
            auth_for(&server).await,
            "a@b.c".to_string(),
            SecretText::new("master"),
            "0123456789abcdef".to_string(),
        );
        account.bearer().await.expect("first");
        account.bearer().await.expect("second remints");
        server.verify().await;
    }

    #[tokio::test]
    async fn concurrent_refresh_on_same_failed_token_mints_once() {
        let server = GatedBearerServer::start(
            vec![
                format!("Auth=stale-tok\nExpiry={FUTURE_EXPIRY}\n"),
                format!("Auth=fresh-tok\nExpiry={FUTURE_EXPIRY}\n"),
                format!("Auth=newer-tok\nExpiry={FUTURE_EXPIRY}\n"),
            ],
            1,
        )
        .await;
        let auth = GoogleAuth::with_parts(
            http_client().expect("client"),
            AuthEndpoints::under_base(&server.uri),
        );
        let account = Arc::new(AccountAuth::new(
            auth,
            "a@b.c".to_string(),
            SecretText::new("master"),
            "0123456789abcdef".to_string(),
        ));

        let stale = account.bearer().await.expect("initial bearer");
        assert_eq!(stale.expose(), "stale-tok");

        // Start the first refresh and wait until its request is paused on the
        // server, proving all subsequent callers race while it is in-flight.
        let mut handles = Vec::new();
        {
            let account = Arc::clone(&account);
            let failed = stale.clone();
            handles.push(tokio::spawn(async move { account.refresh(&failed).await }));
        }
        server.entered.notified().await;

        let started = Arc::new(Barrier::new(8));
        for _ in 0..7 {
            let account = Arc::clone(&account);
            let started = Arc::clone(&started);
            let failed = stale.clone();
            handles.push(tokio::spawn(async move {
                started.wait().await;
                account.refresh(&failed).await
            }));
        }
        started.wait().await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        server.release.notify_one();
        let mut fresh = None;
        for h in handles {
            let token = h.await.expect("join").expect("refresh");
            assert_eq!(token.expose(), "fresh-tok");
            fresh = Some(token);
        }
        assert_eq!(server.calls(), 2);

        // A subsequent 401 on the newly minted token must trigger a real refresh.
        let newer = account
            .refresh(fresh.as_ref().expect("fresh token"))
            .await
            .expect("second refresh");
        assert_eq!(newer.expose(), "newer-tok");
        assert_eq!(server.calls(), 3);
    }

    #[tokio::test]
    async fn unknown_error_code_is_sanitized_and_truncated() {
        let server = MockServer::start().await;
        let raw_code = format!(
            "Bad\x1b[31m\t\x00<script>alert(1)</script>{}",
            "X".repeat(200)
        );
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(ResponseTemplate::new(403).set_body_string(format!("Error={raw_code}\n")))
            .expect(1)
            .mount(&server)
            .await;

        let auth = auth_for(&server).await;
        let err = auth
            .mint_bearer("a@b.c", &SecretText::new("master"), "0123456789abcdef")
            .await
            .expect_err("unknown error code must fail");
        let expected = format!("Bad__31m___script_alert_1___script_{}", "X".repeat(29));
        assert_eq!(expected.len(), MAX_ERROR_CODE_LEN);
        assert_eq!(err, AuthError::OtherCode(expected));
        assert!(
            !err.to_string().chars().any(char::is_control),
            "Display output must not contain control characters: {:?}",
            err.to_string()
        );
        server.verify().await;
    }
}
