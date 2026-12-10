//! Bounded sliding-window login rate limiter.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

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
    inner: Arc<Mutex<LoginLimiterState>>,
    max_failures_per_ip: usize,
    max_global_failures: usize,
    window_ms: i64,
}

#[derive(Default)]
struct LoginLimiterState {
    per_ip: HashMap<IpAddr, VecDeque<i64>>,
    global: VecDeque<(IpAddr, i64)>,
}

/// Atomic reservation returned by [`AdminLoginRateLimiter::try_acquire`].
///
/// The attempt counts as a failure by default (including on password mismatch
/// or mid-flight request cancellation). Call [`Self::record_success`] once
/// authentication succeeds to clear this peer IP's failure entries.
#[must_use = "login reservation remains counted as a failure unless record_success is called"]
pub struct LoginAttemptGuard {
    inner: Arc<Mutex<LoginLimiterState>>,
    peer_ip: IpAddr,
}

impl fmt::Debug for LoginAttemptGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { inner: _, peer_ip } = self;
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
        if let Ok(mut state) = self.inner.lock() {
            state.per_ip.remove(&self.peer_ip);
            state.global.retain(|(ip, _)| *ip != self.peer_ip);
        }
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
            inner: Arc::new(Mutex::new(LoginLimiterState::default())),
            max_failures_per_ip: max_failures_per_ip.max(1),
            max_global_failures: max_global_failures.max(1),
            window_ms: window_ms.max(1000),
        }
    }

    /// Atomically verify that `peer_ip` and the global backstop are within
    /// budget and reserve one failure slot for this login attempt.
    ///
    /// Checking the per-IP window before touching the global window ensures a
    /// single LAN host spamming bad passwords can never exhaust the global
    /// backstop and lock out the real admin on another host.
    pub fn try_acquire(&self, peer_ip: IpAddr, now_ms: i64) -> Result<LoginAttemptGuard, u64> {
        let Ok(mut state) = self.inner.lock() else {
            return Err(60);
        };
        let cutoff = now_ms.saturating_sub(self.window_ms);

        prune_global_window(&mut state.global, cutoff);

        let remove_empty = if let Some(ip_q) = state.per_ip.get_mut(&peer_ip) {
            prune_window(ip_q, cutoff);
            if ip_q.len() >= self.max_failures_per_ip {
                let oldest = ip_q.front().copied().unwrap_or(now_ms);
                let wait_ms = oldest.saturating_add(self.window_ms).saturating_sub(now_ms);
                return Err(ceil_secs(wait_ms).max(1));
            }
            ip_q.is_empty()
        } else {
            false
        };
        if remove_empty {
            state.per_ip.remove(&peer_ip);
        }

        if state.global.len() >= self.max_global_failures {
            let oldest = state.global.front().map_or(now_ms, |(_, ts)| *ts);
            let wait_ms = oldest.saturating_add(self.window_ms).saturating_sub(now_ms);
            return Err(ceil_secs(wait_ms).max(1));
        }

        if !state.per_ip.contains_key(&peer_ip) && state.per_ip.len() >= MAX_TRACKED_LOGIN_IPS {
            state.per_ip.retain(|_, q| {
                prune_window(q, cutoff);
                !q.is_empty()
            });
            if state.per_ip.len() >= MAX_TRACKED_LOGIN_IPS
                && let Some(oldest_ip) = state
                    .per_ip
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(i64::MIN))
                    .map(|(ip, _)| *ip)
            {
                state.per_ip.remove(&oldest_ip);
            }
        }

        state.per_ip.entry(peer_ip).or_default().push_back(now_ms);
        state.global.push_back((peer_ip, now_ms));
        Ok(LoginAttemptGuard {
            inner: Arc::clone(&self.inner),
            peer_ip,
        })
    }
}

fn prune_window(q: &mut VecDeque<i64>, cutoff: i64) {
    while let Some(&front) = q.front() {
        if front <= cutoff {
            q.pop_front();
        } else {
            break;
        }
    }
}

fn prune_global_window(q: &mut VecDeque<(IpAddr, i64)>, cutoff: i64) {
    while let Some(&(_, front)) = q.front() {
        if front <= cutoff {
            q.pop_front();
        } else {
            break;
        }
    }
}

fn ceil_secs(ms: i64) -> u64 {
    u64::try_from(ms.max(0)).unwrap_or(0).div_ceil(1000)
}
