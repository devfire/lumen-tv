//! HTTP router, shared server state, and request extractors.
//!
//! Wires `/healthz`, `/readyz`, device-code pairing (`/v1/pair`,
//! `/v1/pair/poll`), the device-authenticated TV API (`/v1/me`,
//! `/v1/slideshow/*`, `/v1/media/{id}/image`), and the household admin web UI
//! (`/`, `/login`, `/logout`, `/link`, `/pair`, `/sync`).

pub mod pair;
pub mod tv;
pub mod web;

use std::convert::Infallible;
use std::future::{Future, IntoFuture};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, State};
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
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
use crate::sync_worker::{SyncDrainReport, SyncWorker};

use self::pair::PairingRateLimiter;
pub use self::web::AdminSession;
use self::web::{AccountLinker, AdminAuth, AdminLoginRateLimiter};

const MAX_BEARER_TOKEN_LEN: usize = 256;
const MAX_PAIR_REQUEST_BYTES: usize = 4096;

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub cache: PassThroughCache,
    pub clock: Arc<dyn Clock>,
    pub pair_limiter: PairingRateLimiter,
    pub admin_auth: Option<AdminAuth>,
    pub admin_login_limiter: AdminLoginRateLimiter,
    pub sync_worker: Option<SyncWorker>,
    pub account_linker: Option<Arc<dyn AccountLinker>>,
    draining: Arc<AtomicBool>,
}

impl AppState {
    pub fn new(db: Db, cache: PassThroughCache) -> Self {
        let clock = cache.clock();
        Self {
            db,
            cache,
            clock,
            pair_limiter: PairingRateLimiter::default(),
            admin_auth: None,
            admin_login_limiter: AdminLoginRateLimiter::default(),
            sync_worker: None,
            account_linker: None,
            draining: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_pair_limiter(mut self, limiter: PairingRateLimiter) -> Self {
        self.pair_limiter = limiter;
        self
    }

    pub fn with_admin_auth(mut self, admin_auth: AdminAuth) -> Self {
        self.admin_auth = Some(admin_auth);
        self
    }

    pub fn with_admin_login_limiter(mut self, limiter: AdminLoginRateLimiter) -> Self {
        self.admin_login_limiter = limiter;
        self
    }

    pub fn with_sync_worker(mut self, worker: SyncWorker) -> Self {
        self.sync_worker = Some(worker);
        self
    }

    pub fn with_account_linker(mut self, linker: Arc<dyn AccountLinker>) -> Self {
        self.account_linker = Some(linker);
        self
    }

    /// Flip readiness to failing and signal background cache + sync workers to
    /// stop accepting new work before draining in-flight tasks on shutdown
    /// (`rust-resilient-services` #8).
    pub fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::SeqCst);
        if draining {
            self.cache.begin_shutdown();
            if let Some(worker) = &self.sync_worker {
                worker.begin_shutdown();
            }
        }
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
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

pub fn router(state: AppState) -> Router {
    let pair_routes = Router::new()
        .route("/v1/pair", post(pair::start_pairing))
        .route("/v1/pair/poll", post(pair::poll_pairing))
        .layer(DefaultBodyLimit::max(MAX_PAIR_REQUEST_BYTES));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/me", get(tv::get_me))
        .route("/v1/albums", get(tv::get_albums))
        .route("/v1/slideshow/next", get(tv::get_slideshow_next))
        .route("/v1/slideshow/prev", get(tv::get_slideshow_prev))
        .route("/v1/slideshow/peek", get(tv::get_slideshow_peek))
        .route("/v1/media/{id}/image", get(tv::get_media_image))
        .merge(pair_routes)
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
}
