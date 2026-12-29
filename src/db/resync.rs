//! Per-account periodic resync policy, decoded once from
//! `accounts.resync_interval_secs`.

use std::time::Duration;

use crate::config::MIN_SYNC_INTERVAL_SECS;
use crate::error::{AppError, AppResult};

/// Shortest periodic resync interval, per account or server-wide.
pub const MIN_RESYNC_INTERVAL: Duration = Duration::from_secs(MIN_SYNC_INTERVAL_SECS);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResyncPolicy {
    /// Follow the server default (`sync.interval_secs`).
    Inherit,
    /// Never resync periodically; manual sync only.
    ManualOnly,
    /// Resync at this period, at least [`MIN_RESYNC_INTERVAL`].
    Every(Duration),
}

impl ResyncPolicy {
    /// Decode the column: `NULL` inherits, `0` is manual-only, anything else
    /// is a period in seconds.
    pub(super) fn from_column(secs: Option<i64>) -> AppResult<Self> {
        match secs {
            None => Ok(Self::Inherit),
            Some(0) => Ok(Self::ManualOnly),
            Some(secs) => u64::try_from(secs)
                .map(|secs| Self::Every(Duration::from_secs(secs)))
                .map_err(|_| AppError::Internal(format!("negative resync interval {secs}"))),
        }
    }

    /// Encode for the column, rejecting periods below [`MIN_RESYNC_INTERVAL`].
    pub(super) fn to_column(self) -> AppResult<Option<i64>> {
        match self {
            Self::Inherit => Ok(None),
            Self::ManualOnly => Ok(Some(0)),
            Self::Every(period) => i64::try_from(period.as_secs())
                .ok()
                .filter(|_| period >= MIN_RESYNC_INTERVAL)
                .map(Some)
                .ok_or_else(|| {
                    AppError::config(format!(
                        "resync interval must be >= {MIN_SYNC_INTERVAL_SECS} seconds"
                    ))
                }),
        }
    }

    /// Time between periodic syncs given the server `default`, or `None` when
    /// the account is never periodically due.
    pub fn period(self, default: Duration) -> Option<Duration> {
        match self {
            Self::Inherit => Some(default.max(MIN_RESYNC_INTERVAL)),
            Self::ManualOnly => None,
            Self::Every(period) => Some(period.max(MIN_RESYNC_INTERVAL)),
        }
    }
}
