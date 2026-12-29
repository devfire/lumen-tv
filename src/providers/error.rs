//! Errors of the provider layer: library sync and account linking.

use thiserror::Error;

use crate::crypto::CryptoError;
use crate::db::{CommitError, DbError};
use crate::providers::amazon::auth::CookieError;
use crate::providers::google::auth::AuthError;
use crate::providers::google::wire::WireError;
use crate::providers::http::HttpError;

/// Why a library sync (or the credential handling shared with image and video
/// fetches) failed.
#[derive(Debug, Error)]
pub enum SyncError {
    /// The account must be re-linked; the TV surfaces this as an actionable
    /// state.
    #[error("account needs relink")]
    NeedsRelink,

    /// Another sync process concurrently modified this account's sync state
    /// or credentials while this sync was in flight.
    #[error("sync conflict: account state changed concurrently")]
    Conflict,

    /// Upstream deterministically rejected a stale or expired sync/resume
    /// token; the account is transitioned to `needs_resync`.
    #[error("sync token rejected by upstream: {0}")]
    TokenRejected(String),

    /// Cleanly cancelled, e.g. during graceful shutdown.
    #[error("operation cancelled")]
    Cancelled,

    #[error("upstream error: {0}")]
    Upstream(String),

    /// The account does not exist.
    #[error("not found")]
    NotFound,

    #[error(transparent)]
    Db(#[from] DbError),

    #[error("internal error: {0}")]
    Internal(String),
}

pub type SyncResult<T> = Result<T, SyncError>;

impl SyncError {
    /// Stable machine-readable code for logs.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NeedsRelink => "needs_relink",
            Self::Conflict => "sync_conflict",
            Self::TokenRejected(_) => "sync_token_rejected",
            Self::Cancelled => "cancelled",
            Self::Upstream(_) => "upstream_error",
            Self::NotFound => "not_found",
            Self::Db(e) => e.code(),
            Self::Internal(_) => "internal_error",
        }
    }
}

impl From<CommitError> for SyncError {
    fn from(err: CommitError) -> Self {
        match err {
            CommitError::Conflict => Self::Conflict,
            CommitError::AccountGone => Self::NotFound,
            CommitError::Db(e) => Self::Db(e),
        }
    }
}

impl From<HttpError> for SyncError {
    fn from(err: HttpError) -> Self {
        match err {
            HttpError::Cancelled => Self::Cancelled,
            HttpError::NeedsRelink => Self::NeedsRelink,
            HttpError::Upstream(msg) => Self::Upstream(msg),
        }
    }
}

impl From<AuthError> for SyncError {
    fn from(err: AuthError) -> Self {
        if err.is_relink() {
            Self::NeedsRelink
        } else {
            Self::Upstream(err.to_string())
        }
    }
}

impl From<WireError> for SyncError {
    fn from(err: WireError) -> Self {
        Self::Upstream(format!("protobuf decode failed: {err}"))
    }
}

impl From<CookieError> for SyncError {
    fn from(err: CookieError) -> Self {
        match err {
            CookieError::Invalid(msg) | CookieError::Storage(msg) => Self::Internal(msg),
        }
    }
}

/// Why linking a provider account failed.
#[derive(Debug, Error)]
pub enum LinkError {
    /// The submitted email, token or cookies cannot be used.
    #[error("bad request: {0}")]
    InvalidInput(String),

    /// The provider rejected a well-formed credential.
    #[error("account needs relink")]
    Rejected,

    #[error("upstream error: {0}")]
    Upstream(String),

    #[error(transparent)]
    Db(#[from] DbError),

    #[error("internal error: {0}")]
    Internal(String),
}

impl LinkError {
    /// Stable machine-readable code for logs.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "bad_request",
            Self::Rejected => "needs_relink",
            Self::Upstream(_) => "upstream_error",
            Self::Db(e) => e.code(),
            Self::Internal(_) => "internal_error",
        }
    }
}

impl From<HttpError> for LinkError {
    fn from(err: HttpError) -> Self {
        match err {
            HttpError::Cancelled => Self::Internal("account verification cancelled".to_string()),
            HttpError::NeedsRelink => Self::Rejected,
            HttpError::Upstream(msg) => Self::Upstream(msg),
        }
    }
}

impl From<CookieError> for LinkError {
    fn from(err: CookieError) -> Self {
        match err {
            CookieError::Invalid(msg) => Self::InvalidInput(msg),
            CookieError::Storage(msg) => Self::Internal(msg),
        }
    }
}

impl From<CryptoError> for LinkError {
    fn from(err: CryptoError) -> Self {
        Self::Internal(err.to_string())
    }
}
