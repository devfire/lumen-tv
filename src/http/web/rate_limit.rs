//! Bounded sliding-window login rate limiter built on [`SlidingWindowLimiter`].

use std::fmt;
use std::net::IpAddr;

use crate::http::rate_limit::{SlidingWindowConfig, SlidingWindowError, SlidingWindowLimiter};

/// Default login rate limiter: 5 failed attempts per 60 seconds per peer IP,
/// with a larger global backstop across all clients.
pub const DEFAULT_MAX_LOGIN_FAILURES: usize = 5;
const DEFAULT_GLOBAL_LOGIN_MULTIPLIER: usize = 6;
pub const DEFAULT_MAX_GLOBAL_LOGIN_FAILURES: usize =
    DEFAULT_MAX_LOGIN_FAILURES * DEFAULT_GLOBAL_LOGIN_MULTIPLIER;
pub const DEFAULT_LOGIN_WINDOW_MS: i64 = 60_000;
/// Maximum distinct peer IPs tracked simultaneously in [`AdminLoginRateLimiter`].
pub const MAX_TRACKED_LOGIN_IPS: usize = 1024;

/// Bounded sliding-window login rate limiter keyed by unspoofable peer socket
/// IP with a larger global backstop.
///
/// Uses atomic check-and-reserve ([`Self::try_acquire`]) so concurrent login
/// attempts on a multi-threaded runtime cannot bypass the window via a
/// check-then-record race.
#[derive(Clone)]
pub struct AdminLoginRateLimiter {
    limiter: SlidingWindowLimiter<IpAddr>,
}

/// Atomic reservation returned by [`AdminLoginRateLimiter::try_acquire`].
///
/// The attempt counts as a failure by default (including on password mismatch
/// or mid-flight request cancellation). Call [`Self::record_success`] once
/// authentication succeeds to clear this peer IP's failure entries.
#[must_use = "login reservation remains counted as a failure unless record_success is called"]
pub struct LoginAttemptGuard {
    limiter: SlidingWindowLimiter<IpAddr>,
    peer_ip: IpAddr,
}

impl fmt::Debug for LoginAttemptGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            limiter: _,
            peer_ip,
        } = self;
        f.debug_struct("LoginAttemptGuard")
            .field("peer_ip", peer_ip)
            .finish()
    }
}

impl LoginAttemptGuard {
    /// Release this peer IP's failure window (including this reserved attempt)
    /// and remove this peer IP's entries from the global backstop without
    /// erasing other clients' failures.
    pub fn record_success(self) {
        self.limiter.clear_key(&self.peer_ip);
    }

    /// Explicitly retain the reserved slot as a failure (equivalent to dropping
    /// the guard).
    pub fn record_failure(self) {
        // Reservation was already recorded atomically in `try_acquire`.
    }
}

impl Default for AdminLoginRateLimiter {
    fn default() -> Self {
        Self::with_limits(
            DEFAULT_MAX_LOGIN_FAILURES,
            DEFAULT_MAX_GLOBAL_LOGIN_FAILURES,
            DEFAULT_LOGIN_WINDOW_MS,
        )
    }
}

impl AdminLoginRateLimiter {
    pub fn new(max_failures_per_ip: usize, window_ms: i64) -> Self {
        let per_ip = max_failures_per_ip.max(1);
        let global = per_ip.saturating_mul(DEFAULT_GLOBAL_LOGIN_MULTIPLIER);
        Self::with_limits(per_ip, global, window_ms)
    }

    pub fn with_limits(
        max_failures_per_ip: usize,
        max_global_failures: usize,
        window_ms: i64,
    ) -> Self {
        Self {
            limiter: SlidingWindowLimiter::new(SlidingWindowConfig {
                max_per_key: max_failures_per_ip,
                max_global: max_global_failures,
                window_ms,
                max_tracked_keys: MAX_TRACKED_LOGIN_IPS,
            }),
        }
    }

    /// Atomically verify that `peer_ip` and the global backstop are within
    /// budget and reserve one failure slot for this login attempt.
    ///
    /// Checking the per-IP window before touching the global window ensures a
    /// single LAN host spamming bad passwords can never exhaust the global
    /// backstop and lock out the real admin on another host.
    pub fn try_acquire(&self, peer_ip: IpAddr, now_ms: i64) -> Result<LoginAttemptGuard, u64> {
        self.limiter
            .try_acquire(peer_ip, now_ms)
            .map(|()| LoginAttemptGuard {
                limiter: self.limiter.clone(),
                peer_ip,
            })
            .map_err(|err| match err {
                SlidingWindowError::RateLimited { retry_after_secs } => retry_after_secs,
                SlidingWindowError::LockPoisoned => 60,
            })
    }
}
