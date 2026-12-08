//! Application error type with a stable TV-facing error envelope.
//!
//! Every error maps to a machine-readable `code` the TV client can act on.
//! Internal details are logged server-side; the wire message for 5xx errors
//! never leaks implementation detail.

use axum::Json;
use axum::http::header::{RETRY_AFTER, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use thiserror::Error;

/// Why a bearer-authenticated request was rejected with `401 Unauthorized`.
///
/// Controls the RFC 6750 §3 / RFC 9110 §15.5.2 `WWW-Authenticate` challenge:
/// missing or non-Bearer credentials emit `Bearer`, while a presented but
/// malformed/unknown/revoked bearer token emits `Bearer error="invalid_token"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnauthorizedReason {
    /// No bearer token was presented (or an unsupported auth scheme was used).
    MissingCredentials,
    /// A bearer token was presented, but was malformed, unknown, or revoked.
    InvalidToken,
}

impl UnauthorizedReason {
    pub fn www_authenticate_header(self) -> &'static str {
        match self {
            Self::MissingCredentials => "Bearer",
            Self::InvalidToken => r#"Bearer error="invalid_token""#,
        }
    }
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),

    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("crypto error: {0}")]
    Crypto(&'static str),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("unauthorized")]
    Unauthorized(UnauthorizedReason),

    #[error("not found")]
    NotFound,

    #[error("method not allowed")]
    MethodNotAllowed,

    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("unsupported media type: {0}")]
    UnsupportedMediaType(String),

    /// The linked Google account must be re-linked (BadAuthentication /
    /// NeedsBrowser upstream). The TV surfaces this as an actionable state.
    #[error("account needs relink")]
    NeedsRelink,

    /// Another sync process concurrently modified this account's sync state
    /// or credentials while this sync was in flight.
    #[error("sync conflict: account state changed concurrently")]
    SyncConflict,

    /// Upstream deterministically rejected a stale or expired sync/resume
    /// token; the account has been transitioned to `needs_resync`.
    #[error("sync token rejected by upstream: {0}")]
    SyncTokenRejected(String),

    /// An in-flight operation was cleanly cancelled (e.g. during graceful
    /// shutdown).
    #[error("operation cancelled")]
    Cancelled,

    /// The cache directory is locked by another process (e.g. `lumen serve`
    /// while `lumen cache gc` is invoked, or two concurrent `lumen cache gc`
    /// runs).
    #[error(
        "cache directory is locked by another lumen process (stop `lumen serve` or let the built-in janitor run)"
    )]
    CacheLocked,

    #[error("pairing code has expired")]
    PairingExpired,

    #[error("pairing code locked after too many attempts")]
    PairingLocked,

    #[error("pairing code has already been approved")]
    PairingAlreadyApproved,

    #[error("too many requests; slow down")]
    RateLimited { retry_after_secs: u64 },

    #[error("upstream error: {0}")]
    Upstream(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl AppError {
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    /// Stable machine-readable code for the TV error envelope.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "config_error",
            Self::Db(_) | Self::Migrate(_) => "db_error",
            Self::Io(_) => "io_error",
            Self::Crypto(_) => "crypto_error",
            Self::BadRequest(_) => "bad_request",
            Self::Forbidden(_) => "forbidden",
            Self::Unauthorized(_) => "unauthorized",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::PayloadTooLarge(_) => "payload_too_large",
            Self::UnsupportedMediaType(_) => "unsupported_media_type",
            Self::NeedsRelink => "needs_relink",
            Self::SyncConflict => "sync_conflict",
            Self::SyncTokenRejected(_) => "sync_token_rejected",
            Self::Cancelled => "cancelled",
            Self::CacheLocked => "cache_locked",
            Self::PairingExpired => "pairing_expired",
            Self::PairingLocked => "pairing_locked",
            Self::PairingAlreadyApproved => "pairing_already_approved",
            Self::RateLimited { .. } => "rate_limited",
            Self::Upstream(_) => "upstream_error",
            Self::Internal(_) => "internal_error",
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::NeedsRelink
            | Self::SyncConflict
            | Self::CacheLocked
            | Self::PairingAlreadyApproved => StatusCode::CONFLICT,
            Self::PairingExpired | Self::PairingLocked => StatusCode::GONE,
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::Upstream(_) | Self::SyncTokenRejected(_) => StatusCode::BAD_GATEWAY,
            Self::Cancelled => StatusCode::SERVICE_UNAVAILABLE,
            Self::Config(_)
            | Self::Db(_)
            | Self::Migrate(_)
            | Self::Io(_)
            | Self::Crypto(_)
            | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Message safe to send to clients: 5xx collapses to a generic string so
    /// SQL paths, file paths and upstream bodies never reach the TV.
    fn public_message(&self) -> String {
        if self.status().is_server_error() {
            "internal error".to_string()
        } else {
            self.to_string()
        }
    }
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: String,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = self.status();
        if status.is_server_error() {
            tracing::error!(code = self.code(), error = %self, "request failed");
        }
        let retry_after = match self {
            Self::RateLimited { retry_after_secs } => Some(retry_after_secs.max(1)),
            Self::Config(_)
            | Self::Db(_)
            | Self::Migrate(_)
            | Self::Io(_)
            | Self::Crypto(_)
            | Self::BadRequest(_)
            | Self::Forbidden(_)
            | Self::Unauthorized(_)
            | Self::NotFound
            | Self::MethodNotAllowed
            | Self::PayloadTooLarge(_)
            | Self::UnsupportedMediaType(_)
            | Self::NeedsRelink
            | Self::SyncConflict
            | Self::SyncTokenRejected(_)
            | Self::Cancelled
            | Self::CacheLocked
            | Self::PairingExpired
            | Self::PairingLocked
            | Self::PairingAlreadyApproved
            | Self::Upstream(_)
            | Self::Internal(_) => None,
        };
        let www_authenticate = match self {
            Self::Unauthorized(reason) => Some(reason.www_authenticate_header()),
            Self::Config(_)
            | Self::Db(_)
            | Self::Migrate(_)
            | Self::Io(_)
            | Self::Crypto(_)
            | Self::BadRequest(_)
            | Self::Forbidden(_)
            | Self::NotFound
            | Self::MethodNotAllowed
            | Self::PayloadTooLarge(_)
            | Self::UnsupportedMediaType(_)
            | Self::NeedsRelink
            | Self::SyncConflict
            | Self::SyncTokenRejected(_)
            | Self::Cancelled
            | Self::CacheLocked
            | Self::PairingExpired
            | Self::PairingLocked
            | Self::PairingAlreadyApproved
            | Self::RateLimited { .. }
            | Self::Upstream(_)
            | Self::Internal(_) => None,
        };
        let body = ErrorEnvelope {
            error: ErrorBody {
                code: self.code(),
                message: self.public_message(),
            },
        };
        let mut resp = (status, Json(body)).into_response();
        if let Some(secs) = retry_after
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(RETRY_AFTER, val);
        }
        if let Some(challenge) = www_authenticate {
            resp.headers_mut()
                .insert(WWW_AUTHENTICATE, HeaderValue::from_static(challenge));
        }
        resp
    }
}

pub type AppResult<T> = Result<T, AppError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_statuses_are_stable() {
        assert_eq!(AppError::NotFound.code(), "not_found");
        assert_eq!(AppError::NotFound.status(), StatusCode::NOT_FOUND);
        assert_eq!(AppError::NeedsRelink.code(), "needs_relink");
        assert_eq!(
            AppError::Unauthorized(UnauthorizedReason::MissingCredentials).code(),
            "unauthorized"
        );
        assert_eq!(
            AppError::Unauthorized(UnauthorizedReason::InvalidToken).status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            AppError::Upstream("x".into()).status(),
            StatusCode::BAD_GATEWAY
        );
    }

    #[test]
    fn server_errors_do_not_leak_detail() {
        let e = AppError::Internal("secret path /data/lumen.db".into());
        assert_eq!(e.public_message(), "internal error");
        let e = AppError::BadRequest("size must be a bucket".into());
        assert!(e.public_message().contains("bucket"));
    }

    #[test]
    fn unauthorized_responses_include_www_authenticate_header() {
        let missing =
            AppError::Unauthorized(UnauthorizedReason::MissingCredentials).into_response();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            missing
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );

        let invalid = AppError::Unauthorized(UnauthorizedReason::InvalidToken).into_response();
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            invalid
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some(r#"Bearer error="invalid_token""#)
        );
    }
}
