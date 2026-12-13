//! Generic bounded per-key + global sliding-window rate limiter.
//!
//! Shared by both the TV pairing start endpoint (`PairingRateLimiter`) and the
//! household admin login endpoint (`AdminLoginRateLimiter`). Timestamps are
//! injected by callers (via [`crate::cache::Clock`]) so tests stay 100%
//! deterministic without wall-clock sleeps.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

/// Configuration for [`SlidingWindowLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlidingWindowConfig {
    /// Maximum allowed acquisitions per key within `window_ms` (clamped to >= 1).
    pub max_per_key: usize,
    /// Maximum allowed acquisitions across all keys within `window_ms` (clamped to >= 1).
    pub max_global: usize,
    /// Sliding window duration in milliseconds (clamped to >= 1000).
    pub window_ms: i64,
    /// Maximum distinct keys tracked simultaneously (clamped to >= 1).
    pub max_tracked_keys: usize,
}

/// Failure reason returned by [`SlidingWindowLimiter::try_acquire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlidingWindowError {
    /// Per-key or global cap exceeded; retry after at least `retry_after_secs`.
    RateLimited { retry_after_secs: u64 },
    /// Internal mutex was poisoned by a panic on another thread.
    LockPoisoned,
}

/// Bounded, clock-injected sliding-window rate limiter with per-key and global
/// caps.
///
/// Uses `std::sync::Mutex` with microsecond-short critical sections (never held
/// across `.await`).
pub struct SlidingWindowLimiter<K> {
    inner: Arc<Mutex<SlidingWindowState<K>>>,
    max_per_key: usize,
    max_global: usize,
    window_ms: i64,
    max_tracked_keys: usize,
}

impl<K> Clone for SlidingWindowLimiter<K> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            max_per_key: self.max_per_key,
            max_global: self.max_global,
            window_ms: self.window_ms,
            max_tracked_keys: self.max_tracked_keys,
        }
    }
}

struct SlidingWindowState<K> {
    per_key: HashMap<K, VecDeque<i64>>,
    global: VecDeque<(K, i64)>,
}

impl<K> Default for SlidingWindowState<K> {
    fn default() -> Self {
        Self {
            per_key: HashMap::new(),
            global: VecDeque::new(),
        }
    }
}

impl<K: Eq + Hash + Clone> SlidingWindowLimiter<K> {
    pub fn new(config: SlidingWindowConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SlidingWindowState::default())),
            max_per_key: config.max_per_key.max(1),
            max_global: config.max_global.max(1),
            window_ms: config.window_ms.max(1000),
            max_tracked_keys: config.max_tracked_keys.max(1),
        }
    }

    /// Atomically verify that `key` and the global backstop are within budget
    /// at `now_ms`, and record one acquisition if allowed.
    ///
    /// Checking the per-key cap before touching the global window ensures a
    /// single flooding key can never exhaust the global backstop and lock out
    /// other keys.
    pub fn try_acquire(&self, key: K, now_ms: i64) -> Result<(), SlidingWindowError> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| SlidingWindowError::LockPoisoned)?;
        let cutoff = now_ms.saturating_sub(self.window_ms);

        prune_global_window(&mut state.global, cutoff);

        let remove_empty = if let Some(key_q) = state.per_key.get_mut(&key) {
            prune_window(key_q, cutoff);
            if key_q.len() >= self.max_per_key {
                let oldest = key_q.front().copied().unwrap_or(now_ms);
                let wait_ms = oldest.saturating_add(self.window_ms).saturating_sub(now_ms);
                return Err(SlidingWindowError::RateLimited {
                    retry_after_secs: ceil_secs(wait_ms).max(1),
                });
            }
            key_q.is_empty()
        } else {
            false
        };
        if remove_empty {
            state.per_key.remove(&key);
        }

        if state.global.len() >= self.max_global {
            let oldest = state.global.front().map_or(now_ms, |(_, ts)| *ts);
            let wait_ms = oldest.saturating_add(self.window_ms).saturating_sub(now_ms);
            return Err(SlidingWindowError::RateLimited {
                retry_after_secs: ceil_secs(wait_ms).max(1),
            });
        }

        if !state.per_key.contains_key(&key) && state.per_key.len() >= self.max_tracked_keys {
            state.per_key.retain(|_, q| {
                prune_window(q, cutoff);
                !q.is_empty()
            });
            if state.per_key.len() >= self.max_tracked_keys
                && let Some(oldest_key) = state
                    .per_key
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(i64::MIN))
                    .map(|(k, _)| k.clone())
            {
                state.per_key.remove(&oldest_key);
            }
        }

        state
            .per_key
            .entry(key.clone())
            .or_default()
            .push_back(now_ms);
        state.global.push_back((key, now_ms));
        Ok(())
    }

    /// Remove all recorded entries for `key` from both the per-key and global
    /// windows without disturbing other keys.
    pub fn clear_key(&self, key: &K) {
        if let Ok(mut state) = self.inner.lock() {
            state.per_key.remove(key);
            state.global.retain(|(k, _)| k != key);
        }
    }

    #[cfg(test)]
    pub(crate) fn tracked_key_count(&self) -> usize {
        self.inner.lock().map_or(0, |s| s.per_key.len())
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

fn prune_global_window<K>(q: &mut VecDeque<(K, i64)>, cutoff: i64) {
    while let Some((_, front)) = q.front() {
        if *front <= cutoff {
            q.pop_front();
        } else {
            break;
        }
    }
}

/// Round a non-negative millisecond duration up to whole seconds (clamping
/// negative inputs to `0`).
pub(crate) fn ceil_secs(ms: i64) -> u64 {
    u64::try_from(ms.max(0)).unwrap_or(0).div_ceil(1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_per_key_and_global_caps_independently() {
        let limiter = SlidingWindowLimiter::new(SlidingWindowConfig {
            max_per_key: 2,
            max_global: 5,
            window_ms: 60_000,
            max_tracked_keys: 16,
        });
        let t0 = 1_000_000;

        // Two keys fill 4 of 5 global slots.
        for key in ["a", "b"] {
            limiter.try_acquire(key, t0).expect("1st");
            limiter.try_acquire(key, t0 + 1).expect("2nd");
            // Extra requests from a capped key must NOT consume global slots.
            assert_eq!(
                limiter.try_acquire(key, t0 + 2),
                Err(SlidingWindowError::RateLimited {
                    retry_after_secs: 60
                })
            );
        }

        // Third key takes the 5th global slot; fourth key hits global cap.
        limiter.try_acquire("c", t0 + 3).expect("5th global");
        assert_eq!(
            limiter.try_acquire("d", t0 + 4),
            Err(SlidingWindowError::RateLimited {
                retry_after_secs: 60
            })
        );

        // After the window slides past t0, the oldest slot frees up.
        limiter
            .try_acquire("d", t0 + 60_000)
            .expect("recovered after window");
    }

    #[test]
    fn clear_key_removes_only_target_key_from_per_key_and_global() {
        let limiter = SlidingWindowLimiter::new(SlidingWindowConfig {
            max_per_key: 2,
            max_global: 3,
            window_ms: 60_000,
            max_tracked_keys: 16,
        });
        let t0 = 1_000_000;

        limiter.try_acquire("a", t0).expect("a1");
        limiter.try_acquire("a", t0 + 1).expect("a2");
        limiter.try_acquire("b", t0 + 2).expect("b1");
        assert!(matches!(
            limiter.try_acquire("c", t0 + 3),
            Err(SlidingWindowError::RateLimited { .. })
        ));

        // Clearing "a" frees its 2 global slots while keeping "b"'s 1 slot.
        limiter.clear_key(&"a");
        limiter.try_acquire("a", t0 + 4).expect("a reset");
        limiter.try_acquire("b", t0 + 5).expect("b2");
        // "b" still had its 1st slot, so a 3rd attempt for "b" is capped.
        assert!(matches!(
            limiter.try_acquire("b", t0 + 6),
            Err(SlidingWindowError::RateLimited { .. })
        ));
    }

    #[test]
    fn evicts_oldest_tracked_key_when_at_capacity() {
        let limiter = SlidingWindowLimiter::new(SlidingWindowConfig {
            max_per_key: 2,
            max_global: 100,
            window_ms: 60_000,
            max_tracked_keys: 4,
        });
        let t0 = 1_000_000;

        for i in 0..10 {
            limiter.try_acquire(i, t0 + i).expect("within global cap");
        }
        assert_eq!(limiter.tracked_key_count(), 4);
    }

    #[test]
    fn ceil_secs_rounds_up_and_clamps_negative() {
        assert_eq!(ceil_secs(-500), 0);
        assert_eq!(ceil_secs(0), 0);
        assert_eq!(ceil_secs(1), 1);
        assert_eq!(ceil_secs(1000), 1);
        assert_eq!(ceil_secs(1001), 2);
    }
}
