//! Public value types, clock, and error types for the image cache.

use std::path::PathBuf;

use thiserror::Error;

use crate::db::DbError;
use crate::db::now_ms;

/// Wall-clock source for cache freshness, grace, negative TTL and LRU touch
/// throttling. Injected so tests never rely on real sleeps.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
}

/// Production clock backed by `SystemTime::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        now_ms()
    }
}

/// Cache outcome header value (`X-Cache`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheStatus {
    Hit,
    Miss,
    Stale,
}

impl CacheStatus {
    pub fn as_header_value(self) -> &'static str {
        match self {
            Self::Hit => "HIT",
            Self::Miss => "MISS",
            Self::Stale => "STALE",
        }
    }
}

/// A committed cached image ready to be served by the HTTP handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheHit {
    pub key: String,
    pub path: PathBuf,
    pub content_type: String,
    pub bytes: u64,
    pub etag: String,
    pub age_secs: u64,
    pub ttl_secs: u64,
    pub status: CacheStatus,
}

/// Summary of tracked background cache tasks observed during graceful shutdown.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CacheDrainReport {
    pub completed: usize,
    pub panicked: usize,
    pub aborted: usize,
    pub timed_out: bool,
}

#[derive(Debug, Error)]
pub enum CacheError {
    #[error("cached item not found at origin")]
    NotFound,
    #[error("account needs relink")]
    NeedsRelink,
    #[error("origin error: {0}")]
    Upstream(String),
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("cache internal error: {0}")]
    Internal(String),
}

/// Why opening or garbage-collecting a cache directory failed.
#[derive(Debug, Error)]
pub enum MaintenanceError {
    /// Another process holds the cache directory (e.g. `lumen serve` while
    /// `lumen cache gc` is invoked, or two concurrent `lumen cache gc` runs).
    #[error(
        "cache directory is locked by another lumen process (stop `lumen serve` or let the built-in janitor run)"
    )]
    Locked,

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Db(#[from] DbError),

    #[error("internal error: {0}")]
    Internal(String),
}

/// Cloneable error shared across coalesced waiters via `watch`.
#[derive(Debug, Clone)]
pub(super) enum SharedFetchError {
    NotFound,
    NeedsRelink,
    /// Permanent origin rejection (oversized object or disallowed Content-Type);
    /// negatively cached for `neg_ttl_secs` and does not fall back to stale.
    OriginRejected(String),
    OriginTransient(String),
    Internal(String),
}

impl SharedFetchError {
    pub(super) fn allows_stale_fallback(&self) -> bool {
        match self {
            Self::OriginTransient(_) => true,
            Self::NotFound | Self::NeedsRelink | Self::OriginRejected(_) | Self::Internal(_) => {
                false
            }
        }
    }

    pub(super) fn into_cache_error(self) -> CacheError {
        match self {
            Self::NotFound => CacheError::NotFound,
            Self::NeedsRelink => CacheError::NeedsRelink,
            Self::OriginRejected(msg) | Self::OriginTransient(msg) => CacheError::Upstream(msg),
            Self::Internal(msg) => CacheError::Internal(msg),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct CommittedObject {
    pub(super) path: PathBuf,
    pub(super) content_type: String,
    pub(super) bytes: u64,
    pub(super) etag: String,
}
