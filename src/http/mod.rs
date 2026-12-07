//! HTTP router and shared server state.
//!
//! Step 4 wires `/healthz`, `/readyz`, and `GET /v1/media/{id}/image` so the
//! read-through disk cache can be exercised end-to-end over HTTP without a
//! CLI or live socket. Step 5 attaches device authentication, pairing, and
//! the slideshow routes; Step 6 attaches the admin web UI and graceful
//! shutdown.

pub mod tv;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

use crate::cache::PassThroughCache;
use crate::db::Db;

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub cache: PassThroughCache,
    draining: Arc<AtomicBool>,
}

impl AppState {
    pub fn new(db: Db, cache: PassThroughCache) -> Self {
        Self {
            db,
            cache,
            draining: Arc::new(AtomicBool::new(false)),
        }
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

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/v1/media/{id}/image", get(tv::get_media_image))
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
