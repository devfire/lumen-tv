//! HTTP router, shared server state, and request extractors.
//!
//! Wires `/healthz`, `/readyz`, device-code pairing (`/v1/pair`,
//! `/v1/pair/poll`), the device-authenticated TV API (`/v1/me`,
//! `/v1/slideshow/*`, `/v1/media/{id}/image`), and the household admin web UI
//! (`/`, `/login`, `/logout`, `/link`, `/pair`, `/sync`).

pub mod pair;
pub mod rate_limit;
pub mod transfer_log;
pub mod tv;
pub mod web;

use std::convert::Infallible;
use std::future::{Future, IntoFuture};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN};
use axum::http::request::Parts;
use axum::http::uri::Authority;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::cache::{CacheDrainReport, Clock, PassThroughCache};
use crate::crypto::sha256_hex;
use crate::db::Db;
use crate::db::devices::Device;
use crate::error::{AppError, AppResult, UnauthorizedReason};
use crate::providers::VideoOrigin;
use crate::providers::google::GoogleAuthCache;
use crate::sync_worker::{SyncDrainReport, SyncWorker};

use self::pair::PairingRateLimiter;
pub use self::transfer_log::{ImageTransferEntry, ImageTransferLog, TransferLogSnapshot};
pub use self::web::AdminSession;
use self::web::{AccountLinker, AdminAuth, AdminLoginRateLimiter};

const MAX_BEARER_TOKEN_LEN: usize = 256;
const MAX_PAIR_REQUEST_BYTES: usize = 4096;

/// Shared server state. Cloning `AppState` is one `Arc` clone (advanced
/// patterns: single shared ownership), not 8 field clones per request.
/// Fields are accessed via `Deref` to [`AppStateInner`].
#[derive(Clone)]
pub struct AppState {
    inner: Arc<AppStateInner>,
}

#[derive(Clone)]
pub struct AppStateInner {
    pub db: Db,
    pub cache: PassThroughCache,
    pub clock: Arc<dyn Clock>,
    pub pair_limiter: PairingRateLimiter,
    pub admin_auth: Option<AdminAuth>,
    pub admin_login_limiter: AdminLoginRateLimiter,
    pub sync_worker: Option<SyncWorker>,
    pub account_linker: Option<Arc<dyn AccountLinker>>,
    pub auth_cache: Option<Arc<GoogleAuthCache>>,
    pub video_origin: Option<Arc<dyn VideoOrigin>>,
    pub transfer_log: ImageTransferLog,
    draining: Arc<AtomicBool>,
    shutdown: CancellationToken,
}

impl std::ops::Deref for AppState {
    type Target = AppStateInner;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl AppState {
    pub fn new(db: Db, cache: PassThroughCache) -> Self {
        let clock = cache.clock();
        Self {
            inner: Arc::new(AppStateInner {
                db,
                cache,
                clock,
                pair_limiter: PairingRateLimiter::default(),
                admin_auth: None,
                admin_login_limiter: AdminLoginRateLimiter::default(),
                sync_worker: None,
                account_linker: None,
                auth_cache: None,
                video_origin: None,
                transfer_log: ImageTransferLog::default(),
                draining: Arc::new(AtomicBool::new(false)),
                shutdown: CancellationToken::new(),
            }),
        }
    }

    fn with_mut(mut self, f: impl FnOnce(&mut AppStateInner)) -> Self {
        // Builders normally run at the composition root before sharing;
        // if the state was already cloned, fall back to cloning the inner
        // (builder-time only, never on the request path).
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            f(inner);
        } else {
            let mut cloned = (*self.inner).clone();
            f(&mut cloned);
            self.inner = Arc::new(cloned);
        }
        self
    }

    pub fn with_pair_limiter(self, limiter: PairingRateLimiter) -> Self {
        self.with_mut(|i| i.pair_limiter = limiter)
    }

    pub fn with_admin_auth(self, admin_auth: AdminAuth) -> Self {
        self.with_mut(|i| i.admin_auth = Some(admin_auth))
    }

    pub fn with_admin_login_limiter(self, limiter: AdminLoginRateLimiter) -> Self {
        self.with_mut(|i| i.admin_login_limiter = limiter)
    }

    pub fn with_sync_worker(self, worker: SyncWorker) -> Self {
        self.with_mut(|i| i.sync_worker = Some(worker))
    }

    pub fn with_account_linker(self, linker: Arc<dyn AccountLinker>) -> Self {
        self.with_mut(|i| i.account_linker = Some(linker))
    }

    pub fn with_auth_cache(self, auth_cache: Arc<GoogleAuthCache>) -> Self {
        self.with_mut(|i| i.auth_cache = Some(auth_cache))
    }

    pub fn with_video_origin(self, origin: Arc<dyn VideoOrigin>) -> Self {
        self.with_mut(|i| i.video_origin = Some(origin))
    }
}

impl AppStateInner {
    /// Flip readiness to failing and signal background cache + sync workers to
    /// stop accepting new work before draining in-flight tasks on shutdown
    /// (`rust-resilient-services` #8).
    pub fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::SeqCst);
        if draining {
            self.shutdown.cancel();
            self.cache.begin_shutdown();
            if let Some(worker) = &self.sync_worker {
                worker.begin_shutdown();
            }
        }
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// Server-level token cancelled by [`Self::set_draining`]; passed to
    /// video streams so in-flight responses terminate promptly on drain.
    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }
}

/// Canonical peer IP address extracted from Axum's [`ConnectInfo<SocketAddr>`]
/// extension (populated by `into_make_service_with_connect_info::<SocketAddr>()`
/// in [`serve`]).
///
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized to IPv4 so
/// dual-stack listeners assign one bucket per client host. Falls back to
/// `0.0.0.0` only when no `ConnectInfo` extension is present (in-process
/// `oneshot` tests without a socket). Spoofable proxy headers such as
/// `X-Forwarded-For` are never consulted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerIp(pub IpAddr);

impl<S: Send + Sync> FromRequestParts<S> for PeerIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip().to_canonical())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        Ok(Self(ip))
    }
}

/// Authenticated TV device extracted from `Authorization: Bearer <token>`.
#[derive(Debug, Clone)]
pub struct DeviceAuth(pub Device);

impl FromRequestParts<AppState> for DeviceAuth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or(AppError::Unauthorized(
                UnauthorizedReason::MissingCredentials,
            ))?;
        let token = match parse_bearer_header(header) {
            BearerHeader::Token(token) => token,
            BearerHeader::MissingOrUnsupported => {
                return Err(AppError::Unauthorized(
                    UnauthorizedReason::MissingCredentials,
                ));
            }
            BearerHeader::InvalidToken => {
                return Err(AppError::Unauthorized(UnauthorizedReason::InvalidToken));
            }
        };
        let token_hash = sha256_hex(token.as_bytes());
        let now_ms = state.clock.now_ms();
        let device = state
            .db
            .authenticate_device(&token_hash, now_ms)
            .await?
            .ok_or(AppError::Unauthorized(UnauthorizedReason::InvalidToken))?;
        Ok(Self(device))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BearerHeader<'a> {
    Token(&'a str),
    MissingOrUnsupported,
    InvalidToken,
}

fn parse_bearer_header(header: &str) -> BearerHeader<'_> {
    let mut parts = header.split_ascii_whitespace();
    let Some(scheme) = parts.next() else {
        return BearerHeader::MissingOrUnsupported;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return BearerHeader::MissingOrUnsupported;
    }
    let Some(token) = parts.next() else {
        return BearerHeader::MissingOrUnsupported;
    };
    if parts.next().is_some() || token.len() > MAX_BEARER_TOKEN_LEN {
        return BearerHeader::InvalidToken;
    }
    BearerHeader::Token(token)
}

/// Strictly validate a `Host` header value as an RFC 3986 `Authority`
/// (host + optional port, no userinfo, no path/query/whitespace).
pub(super) fn parse_validated_host(raw: &str) -> Option<Authority> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 || trimmed.contains('@') || trimmed.ends_with(':')
    {
        return None;
    }
    let authority: Authority = trimmed.parse().ok()?;
    if authority.as_str() != trimmed {
        return None;
    }
    let host = authority.host();
    if host.is_empty() {
        return None;
    }
    let rest = trimmed.strip_prefix(host)?;
    if !rest.is_empty() {
        let port_str = rest.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.parse::<Ipv6Addr>().ok()?;
    } else {
        // A single trailing dot (FQDN root, e.g. `chirashi.local.`) and
        // underscores (common in LAN/NAS hostnames) are sent by real browsers
        // in `Host`/`Origin`; rejecting them here made every Origin-bearing
        // POST look cross-origin.
        let name = host.strip_suffix('.').unwrap_or(host);
        if name.is_empty()
            || !name.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            return None;
        }
    }
    Some(authority)
}

/// Return `true` when browser fetch-metadata or `Origin` headers indicate a
/// cross-origin request (blocking `no-cors` browser POST self-DoS / login CSRF).
///
/// `Sec-Fetch-Site: same-origin` is browser-computed against the origin the
/// user actually sees, so it is authoritative when present: it overrides the
/// `Origin`/`Host` comparison, which false-positives when `Origin` is the
/// opaque-origin serialization `null` (sent with `same-origin` on
/// `http://localhost:8080` by some browsers) and when a proxy rewrites the
/// `Host`/port the server sees. `cross-site` always rejects. Other/absent
/// fetch-metadata values fall through to the `Origin`/`Host` comparison.
///
/// Non-browser clients (`curl`, TV apps) that send neither `Sec-Fetch-Site`
/// nor `Origin` are unaffected (`false`).
pub(super) fn is_cross_origin_browser_request(headers: &HeaderMap) -> bool {
    let mut fetch_same_origin = false;
    for val in headers.get_all("sec-fetch-site") {
        let Ok(raw) = val.to_str() else {
            return true;
        };
        if raw.trim().eq_ignore_ascii_case("cross-site") {
            return true;
        }
        if raw.trim().eq_ignore_ascii_case("same-origin") {
            fetch_same_origin = true;
        }
    }
    if fetch_same_origin {
        return false;
    }

    let mut origins = headers.get_all(ORIGIN).iter();
    if let Some(first) = origins.next() {
        if origins.next().is_some() {
            return true;
        }
        let Ok(raw_origin) = first.to_str() else {
            return true;
        };
        let Ok(origin_uri) = raw_origin.trim().parse::<Uri>() else {
            return true;
        };
        let default_port = match origin_uri.scheme_str() {
            Some("http") => 80u16,
            Some("https") => 443u16,
            _ => return true,
        };
        let Some(origin_auth) = origin_uri.authority() else {
            return true;
        };
        if origin_auth.as_str().contains('@') {
            return true;
        }
        if let Some(pq) = origin_uri.path_and_query()
            && pq.as_str() != "/"
        {
            return true;
        }
        let Some(host_auth) = headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_validated_host)
        else {
            return true;
        };
        let origin_port = origin_auth.port_u16().unwrap_or(default_port);
        let host_port = host_auth.port_u16().unwrap_or(default_port);
        // Compare with any FQDN root dot stripped (`lumen.local.` == `lumen.local`).
        let origin_host = origin_auth
            .host()
            .strip_suffix('.')
            .unwrap_or(origin_auth.host());
        let host_name = host_auth
            .host()
            .strip_suffix('.')
            .unwrap_or(host_auth.host());
        if !origin_host.eq_ignore_ascii_case(host_name) || origin_port != host_port {
            return true;
        }
    }

    false
}

/// Return `true` iff the request carries a single `Content-Type` header whose
/// media type (ignoring optional parameters like `; charset=utf-8`) matches
/// `expected_media_type` ASCII-case-insensitively.
pub(super) fn has_content_type(headers: &HeaderMap, expected_media_type: &str) -> bool {
    let mut vals = headers.get_all(CONTENT_TYPE).iter();
    let Some(first) = vals.next() else {
        return false;
    };
    if vals.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    let media_type = raw.split(';').next().map(str::trim).unwrap_or("");
    media_type.eq_ignore_ascii_case(expected_media_type)
}

fn v1_router() -> Router<AppState> {
    let pair_routes = Router::new()
        .route("/pair", post(pair::start_pairing))
        .route("/pair/poll", post(pair::poll_pairing))
        .layer(DefaultBodyLimit::max(MAX_PAIR_REQUEST_BYTES));

    Router::new()
        .route("/me", get(tv::get_me))
        .route("/albums", get(tv::get_albums))
        .route("/slideshow/next", get(tv::get_slideshow_next))
        .route("/slideshow/prev", get(tv::get_slideshow_prev))
        .route("/slideshow/peek", get(tv::get_slideshow_peek))
        .route("/media/{id}/image", get(tv::get_media_image))
        .route("/media/{id}/video", get(tv::get_media_video))
        .merge(pair_routes)
        .fallback(v1_not_found)
        .method_not_allowed_fallback(v1_method_not_allowed)
}

async fn v1_not_found() -> AppError {
    AppError::NotFound
}

async fn v1_method_not_allowed() -> AppError {
    AppError::MethodNotAllowed
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .nest("/v1", v1_router())
        .merge(web::web_router())
        .with_state(state)
}

/// Summary of a graceful HTTP + cache + sync worker shutdown drain.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownReport {
    pub http_timed_out: bool,
    pub cache: CacheDrainReport,
    pub sync: SyncDrainReport,
}

impl ShutdownReport {
    pub fn is_truncated(&self) -> bool {
        self.http_timed_out || self.cache.timed_out || self.sync.timed_out
    }
}

/// Run the HTTP server until `shutdown` resolves, then execute an ordered,
/// deadline-bounded drain (`rust-resilient-services` #8):
/// 1. Flip `/readyz` to 503 (`draining`) while keeping `/healthz` 200, and
///    stop enqueueing new background cache prefetches.
/// 2. Stop accepting new TCP connections and drain active HTTP connections.
/// 3. Drain tracked background cache fetches and prefetches under the same
///    overall `drain_timeout` deadline.
/// 4. On deadline expiry, log a warning and abort remaining work so shutdown
///    never hangs indefinitely.
pub async fn serve<F>(
    listener: tokio::net::TcpListener,
    state: AppState,
    shutdown: F,
    drain_timeout: Duration,
) -> AppResult<ShutdownReport>
where
    F: Future<Output = ()> + Send + 'static,
{
    let http_shutdown = CancellationToken::new();

    let (http_result, http_timed_out, deadline) = {
        let mut server_fut = Box::pin(
            axum::serve(
                listener,
                router(state.clone()).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(http_shutdown.clone().cancelled_owned())
            .into_future(),
        );
        tokio::pin!(shutdown);

        let mut http_result: Option<std::io::Result<()>> = None;
        tokio::select! {
            res = &mut server_fut => {
                http_result = Some(res);
                state.set_draining(true);
            }
            () = &mut shutdown => {
                tracing::info!(
                    drain_timeout_secs = drain_timeout.as_secs(),
                    "shutdown signal received; flipping readiness and draining"
                );
                state.set_draining(true);
                http_shutdown.cancel();
            }
        }

        let deadline = tokio::time::Instant::now() + drain_timeout;
        let mut http_timed_out = false;
        if http_result.is_none() {
            match tokio::time::timeout_at(deadline, &mut server_fut).await {
                Ok(res) => {
                    http_result = Some(res);
                }
                Err(_) => {
                    http_timed_out = true;
                    tracing::warn!(
                        drain_timeout_secs = drain_timeout.as_secs(),
                        "HTTP shutdown drain deadline expired; aborting remaining connections"
                    );
                }
            }
        }
        // `server_fut` drops here so stuck HTTP handlers are cancelled before
        // draining remaining background cache tasks.
        (http_result, http_timed_out, deadline)
    };

    let (cache, sync) = tokio::join!(state.cache.drain_until(deadline), async {
        match &state.sync_worker {
            Some(worker) => worker.shutdown_until(deadline).await,
            None => SyncDrainReport::default(),
        }
    });

    if let Some(Err(err)) = http_result {
        return Err(AppError::Io(err));
    }

    let report = ShutdownReport {
        http_timed_out,
        cache,
        sync,
    };
    if report.is_truncated() {
        tracing::warn!(
            http_timed_out = report.http_timed_out,
            cache_timed_out = report.cache.timed_out,
            cache_completed = report.cache.completed,
            cache_aborted = report.cache.aborted,
            cache_panicked = report.cache.panicked,
            sync_timed_out = report.sync.timed_out,
            sync_completed = report.sync.completed,
            sync_aborted = report.sync.aborted,
            sync_panicked = report.sync.panicked,
            "lumen HTTP server stopped after shutdown drain deadline expired"
        );
    } else {
        tracing::info!(
            cache_completed = report.cache.completed,
            cache_panicked = report.cache.panicked,
            sync_completed = report.sync.completed,
            sync_panicked = report.sync.panicked,
            "lumen HTTP server stopped cleanly"
        );
    }
    Ok(report)
}

#[derive(Serialize)]
struct HealthBody {
    status: &'static str,
}

/// Process liveness probe: intentionally touches zero external dependencies
/// so a transient DB/upstream blip never restarts a healthy process.
async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(HealthBody { status: "ok" }))
}

/// Readiness probe: reports ready only when not draining and SQLite answers.
async fn readyz(State(state): State<AppState>) -> Response {
    if state.is_draining() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(HealthBody { status: "draining" }),
        )
            .into_response();
    }
    match state.db.ping().await {
        Ok(()) => (StatusCode::OK, Json(HealthBody { status: "ready" })).into_response(),
        Err(err) => {
            tracing::warn!(error = %err, "readiness check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(HealthBody {
                    status: "not_ready",
                }),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_parser_accepts_valid_and_classifies_missing_vs_invalid() {
        assert_eq!(
            parse_bearer_header("Bearer abc123"),
            BearerHeader::Token("abc123")
        );
        assert_eq!(
            parse_bearer_header("bearer abc123"),
            BearerHeader::Token("abc123")
        );
        assert_eq!(
            parse_bearer_header("Basic abc123"),
            BearerHeader::MissingOrUnsupported
        );
        assert_eq!(
            parse_bearer_header("Bearer "),
            BearerHeader::MissingOrUnsupported
        );
        assert_eq!(parse_bearer_header(""), BearerHeader::MissingOrUnsupported);
        assert_eq!(
            parse_bearer_header("Bearer a b"),
            BearerHeader::InvalidToken
        );
        let oversize = format!("Bearer {}", "x".repeat(MAX_BEARER_TOKEN_LEN + 1));
        assert_eq!(parse_bearer_header(&oversize), BearerHeader::InvalidToken);
    }

    #[test]
    fn parse_validated_host_enforces_strict_authority_syntax() {
        for valid in [
            "192.168.1.50:8080",
            "192.168.1.50",
            "lumen.local:8080",
            "localhost",
            "[::1]:8080",
            "[fe80::1]",
            // FQDN root dot and LAN underscore hostnames (real browsers send both).
            "chirashi.local.:8080",
            "lumen_tv.local:8080",
        ] {
            assert!(
                parse_validated_host(valid).is_some(),
                "expected valid host: {valid}"
            );
        }

        for invalid in [
            "",
            ":::][[",
            "evil.example/foo@bar",
            "user@192.168.1.50:8080",
            "192.168.1.50:99999",
            "192.168.1.50:",
            "[not-ipv6]:8080",
            "..example",
            "-bad.example",
            "bad-.example",
            "bad.example..",
            ".",
            &"a".repeat(256),
        ] {
            assert!(
                parse_validated_host(invalid).is_none(),
                "expected invalid host: {invalid}"
            );
        }
    }

    #[test]
    fn cross_origin_browser_request_classifies_fetch_metadata_and_origin() {
        use axum::http::HeaderValue;

        // Non-browser request (no Sec-Fetch-Site, no Origin) is allowed.
        let empty = HeaderMap::new();
        assert!(!is_cross_origin_browser_request(&empty));

        // Same-origin fetch metadata + matching Origin/Host is allowed.
        let mut same = HeaderMap::new();
        same.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        same.insert(HOST, HeaderValue::from_static("192.168.1.42:8080"));
        same.insert(ORIGIN, HeaderValue::from_static("http://192.168.1.42:8080"));
        assert!(!is_cross_origin_browser_request(&same));
        // `Origin: null` (opaque origin) with browser-computed
        // `Sec-Fetch-Site: same-origin` on localhost is same-origin: fetch
        // metadata overrides the unparseable Origin (live regression).
        let mut null_same_origin = HeaderMap::new();
        null_same_origin.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        null_same_origin.insert(HOST, HeaderValue::from_static("localhost:8080"));
        null_same_origin.insert(ORIGIN, HeaderValue::from_static("null"));
        assert!(!is_cross_origin_browser_request(&null_same_origin));

        // Same-origin fetch metadata also overrides an Origin/Host mismatch
        // caused by a proxy rewriting the Host/port the server sees.
        let mut proxied = HeaderMap::new();
        proxied.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        proxied.insert(HOST, HeaderValue::from_static("lumen:8080"));
        proxied.insert(
            ORIGIN,
            HeaderValue::from_static("https://photos.example.com"),
        );
        assert!(!is_cross_origin_browser_request(&proxied));

        // `same-site` is not trusted the same way: it falls through to the
        // Origin check, so `Origin: null` from a sibling origin still rejects.
        let mut null_same_site = HeaderMap::new();
        null_same_site.insert("sec-fetch-site", HeaderValue::from_static("same-site"));
        null_same_site.insert(HOST, HeaderValue::from_static("localhost:8080"));
        null_same_site.insert(ORIGIN, HeaderValue::from_static("null"));
        assert!(is_cross_origin_browser_request(&null_same_site));

        // A `cross-site` value anywhere wins over a `same-origin` value.
        let mut mixed_fetch = HeaderMap::new();
        mixed_fetch.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        mixed_fetch.append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        mixed_fetch.insert(HOST, HeaderValue::from_static("localhost:8080"));
        mixed_fetch.insert(ORIGIN, HeaderValue::from_static("null"));
        assert!(is_cross_origin_browser_request(&mixed_fetch));

        // Default port normalization (http://lumen.local vs lumen.local:80).
        let mut default_port = HeaderMap::new();
        default_port.insert(HOST, HeaderValue::from_static("lumen.local:80"));
        default_port.insert(ORIGIN, HeaderValue::from_static("http://lumen.local"));
        assert!(!is_cross_origin_browser_request(&default_port));

        // Trailing-dot FQDN Origin vs dotless Host (and vice versa) is same-origin.
        let mut dotted = HeaderMap::new();
        dotted.insert(HOST, HeaderValue::from_static("chirashi.local:8080"));
        dotted.insert(
            ORIGIN,
            HeaderValue::from_static("http://chirashi.local.:8080"),
        );
        assert!(!is_cross_origin_browser_request(&dotted));

        // Underscore LAN hostname with matching Origin/Host is allowed.
        let mut underscore = HeaderMap::new();
        underscore.insert(HOST, HeaderValue::from_static("lumen_tv:8080"));
        underscore.insert(ORIGIN, HeaderValue::from_static("http://lumen_tv:8080"));
        assert!(!is_cross_origin_browser_request(&underscore));
        // Sec-Fetch-Site: cross-site is rejected even without Origin.
        let mut cross_sfs = HeaderMap::new();
        cross_sfs.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(is_cross_origin_browser_request(&cross_sfs));

        // Mismatched Origin host is rejected.
        let mut bad_host = HeaderMap::new();
        bad_host.insert(HOST, HeaderValue::from_static("192.168.1.42:8080"));
        bad_host.insert(ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(is_cross_origin_browser_request(&bad_host));

        // Mismatched Origin port on same host is rejected.
        let mut bad_port = HeaderMap::new();
        bad_port.insert(HOST, HeaderValue::from_static("192.168.1.42:8080"));
        bad_port.insert(ORIGIN, HeaderValue::from_static("http://192.168.1.42:3000"));
        assert!(is_cross_origin_browser_request(&bad_port));

        // Origin: null is rejected.
        let mut null_origin = HeaderMap::new();
        null_origin.insert(HOST, HeaderValue::from_static("192.168.1.42:8080"));
        null_origin.insert(ORIGIN, HeaderValue::from_static("null"));
        assert!(is_cross_origin_browser_request(&null_origin));

        // Origin without Host is rejected.
        let mut no_host = HeaderMap::new();
        no_host.insert(ORIGIN, HeaderValue::from_static("http://192.168.1.42:8080"));
        assert!(is_cross_origin_browser_request(&no_host));
    }

    #[test]
    fn has_content_type_matches_media_type_and_rejects_duplicates() {
        use axum::http::HeaderValue;

        let mut h = HeaderMap::new();
        assert!(!has_content_type(&h, "application/json"));

        h.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("Application/JSON; charset=utf-8"),
        );
        assert!(has_content_type(&h, "application/json"));
        assert!(!has_content_type(&h, "application/x-www-form-urlencoded"));

        h.append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        assert!(!has_content_type(&h, "application/json"));
    }
}
