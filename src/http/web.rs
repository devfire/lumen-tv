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
//! - Every mutating `POST` other than `/login` requires a valid `AdminSession`
//!   AND a constant-time-verified `csrf_token` bound to that session. Handlers
//!   get form fields only through the `VerifiedForm` extractor, which checks
//!   both. That token (unreadable cross-origin, and withheld with the
//!   `SameSite=Lax` cookie on cross-site POSTs) is the CSRF defence for
//!   authenticated POSTs: the `Origin`/`Host` fetch-metadata heuristic is
//!   *not* applied to them, because it false-positives on legitimate LAN
//!   access (trailing-dot/underscore/mDNS hostnames, port-forwarding or
//!   TLS-terminating proxies) even when a valid CSRF token is presented.
//!   The heuristic is kept only on pre-auth `POST /login`, where no CSRF
//!   token exists yet and it stops cross-site POSTs consuming the login
//!   rate-limit budget (admin lockout DoS).
//! - Askama auto-escapes all HTML output (`|safe` is never used), responses
//!   carry strict CSP (`default-src 'none'; script-src 'self';
//!   connect-src 'self'; style-src 'unsafe-inline'; form-action 'self';
//!   frame-ancestors 'none'; base-uri 'none'`),
//!   `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and
//!   `Cache-Control: no-store`.

mod accounts;
mod devices;
mod error;
mod forms;
mod link;
mod login;
mod pair;
mod rate_limit;
mod response;
mod session;
mod settings;
mod status;
mod sync;
mod templates;

#[cfg(test)]
mod tests;

pub use rate_limit::{
    AdminLoginRateLimiter, DEFAULT_LOGIN_WINDOW_MS, DEFAULT_MAX_GLOBAL_LOGIN_FAILURES,
    DEFAULT_MAX_LOGIN_FAILURES, LoginAttemptGuard, MAX_TRACKED_LOGIN_IPS,
};
pub use session::{
    AccountLinker, AdminAuth, AdminSession, DEFAULT_SESSION_TTL_SECS, IssuedSession,
    MAX_REVOKED_SESSIONS, ProviderAccountLinker, SESSION_COOKIE_NAME, SessionStatus,
};

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use tracing::Instrument;

use crate::http::AppState;

use response::apply_security_headers;

/// Maximum form POST body accepted by admin web routes (16 KiB).
pub const MAX_WEB_FORM_BYTES: usize = 16 * 1024;

/// Build the sub-router containing all web admin pages and POST handlers,
/// bounded by [`MAX_WEB_FORM_BYTES`] and wrapped with security headers so
/// framework rejections (`400`, `405`, `413`) also carry full headers.
pub fn web_router() -> Router<AppState> {
    Router::new()
        .route("/", get(status::get_status))
        .route("/logs/images", get(status::get_image_logs))
        .route("/assets/status-logs.js", get(status::get_status_logs_js))
        .route("/login", get(login::get_login).post(login::post_login))
        .route("/logout", post(login::post_logout))
        .route("/link", get(link::get_link).post(link::post_link))
        .route("/settings", get(settings::get_settings))
        .route(
            "/settings/accounts/{id}/resync-interval",
            post(settings::post_resync_interval),
        )
        .route("/link/amazon", post(link::post_link_amazon))
        .route("/pair", get(pair::get_pair).post(pair::post_pair))
        .route(
            "/devices/{id}/accounts",
            get(devices::get_device_accounts).post(devices::post_device_accounts),
        )
        .route("/devices/{id}/revoke", post(devices::post_device_revoke))
        .route("/accounts/{id}/unlink", post(sync::post_account_unlink))
        .route("/sync", post(sync::post_sync))
        .layer(DefaultBodyLimit::max(MAX_WEB_FORM_BYTES))
        .layer(middleware::from_fn(web_request_middleware))
}

async fn web_request_middleware(request: Request, next: Next) -> Response {
    // Names the device or account on every line logged while handling it.
    let span = tracing::error_span!(
        "admin_request",
        method = %request.method(),
        path = request.uri().path()
    );
    let mut resp = next.run(request).instrument(span).await;
    apply_security_headers(&mut resp);
    resp
}
