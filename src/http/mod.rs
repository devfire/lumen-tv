//! HTTP router, shared server state, and request extractors.
//!
//! Wires `/healthz`, `/readyz`, device-code pairing (`/v1/pair`,
//! `/v1/pair/poll`), and the device-authenticated TV API (`/v1/me`,
//! `/v1/slideshow/*`, `/v1/media/{id}/image`). Step 6 attaches the admin web
//! UI and background sync worker.

pub mod pair;
pub mod tv;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::{DefaultBodyLimit, FromRequestParts, State};
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;

use crate::cache::{Clock, PassThroughCache};
use crate::crypto::sha256_hex;
use crate::db::Db;
use crate::db::devices::Device;
use crate::error::AppError;

use self::pair::PairingRateLimiter;

const MAX_BEARER_TOKEN_LEN: usize = 256;
const MAX_PAIR_REQUEST_BYTES: usize = 4096;

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub cache: PassThroughCache,
    pub clock: Arc<dyn Clock>,
    pub pair_limiter: PairingRateLimiter,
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
            draining: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_pair_limiter(mut self, limiter: PairingRateLimiter) -> Self {
        self.pair_limiter = limiter;
        self
    }

    /// Flip readiness to failing before draining in-flight requests on
    /// shutdown (`rust-resilient-services` #8).
    pub fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::SeqCst);
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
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
            .ok_or(AppError::Unauthorized)?;
        let token = parse_bearer_token(header).ok_or(AppError::Unauthorized)?;
        let token_hash = sha256_hex(token.as_bytes());
        let now_ms = state.clock.now_ms();
        let device = state
            .db
            .authenticate_device(&token_hash, now_ms)
            .await?
            .ok_or(AppError::Unauthorized)?;
        Ok(Self(device))
    }
}

fn parse_bearer_token(header: &str) -> Option<&str> {
    let mut parts = header.split_ascii_whitespace();
    let scheme = parts.next()?;
    let token = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    if token.is_empty() || token.len() > MAX_BEARER_TOKEN_LEN {
        return None;
    }
    Some(token)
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
        .route("/v1/slideshow/next", get(tv::get_slideshow_next))
        .route("/v1/slideshow/prev", get(tv::get_slideshow_prev))
        .route("/v1/slideshow/peek", get(tv::get_slideshow_peek))
        .route("/v1/media/{id}/image", get(tv::get_media_image))
        .merge(pair_routes)
        .with_state(state)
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
    fn bearer_parser_accepts_valid_and_rejects_malformed() {
        assert_eq!(parse_bearer_token("Bearer abc123"), Some("abc123"));
        assert_eq!(parse_bearer_token("bearer abc123"), Some("abc123"));
        assert_eq!(parse_bearer_token("Basic abc123"), None);
        assert_eq!(parse_bearer_token("Bearer "), None);
        assert_eq!(parse_bearer_token("Bearer a b"), None);
        assert_eq!(parse_bearer_token(""), None);
    }
}
