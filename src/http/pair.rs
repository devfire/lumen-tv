//! Device-code pairing HTTP endpoints (`POST /v1/pair` and `POST /v1/pair/poll`)
//! plus in-memory bounded rate limiting backed by the shared [`Clock`].

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, HOST};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use crate::crypto::sha256_hex;
use crate::db::devices::{
    PAIRING_POLL_INTERVAL_SECS, PAIRING_TTL_MS, PAIRING_TTL_SECS, PollOutcome,
};
use crate::error::{AppError, AppResult};

use super::AppState;

const MAX_PAIR_BODY_BYTES: usize = 4096;
const MAX_DEVICE_CODE_LEN: usize = 128;
const MAX_START_PER_WINDOW: usize = 10;
const START_WINDOW_MS: i64 = 60_000;
pub const MAX_TRACKED_POLL_KEYS: usize = 1024;
const POLL_TRACK_STALE_MS: i64 = 15 * 60 * 1000;

/// Bounded, clock-injected rate limiter for pairing start and poll endpoints.
/// Uses `std::sync::Mutex` with microsecond-short critical sections (never held
/// across `.await`).
#[derive(Clone)]
pub struct PairingRateLimiter {
    inner: Arc<Mutex<LimiterState>>,
    poll_interval_ms: i64,
}

struct LimiterState {
    start_times: VecDeque<i64>,
    last_poll_by_hash: HashMap<String, i64>,
}

impl Default for PairingRateLimiter {
    fn default() -> Self {
        Self::new(PAIRING_POLL_INTERVAL_SECS)
    }
}

impl PairingRateLimiter {
    pub fn new(poll_interval_secs: u64) -> Self {
        let poll_interval_ms =
            i64::try_from(poll_interval_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
        Self {
            inner: Arc::new(Mutex::new(LimiterState {
                start_times: VecDeque::new(),
                last_poll_by_hash: HashMap::new(),
            })),
            poll_interval_ms,
        }
    }

    pub fn poll_interval_secs(&self) -> u64 {
        u64::try_from(self.poll_interval_ms.max(0)).unwrap_or(0) / 1000
    }

    /// Enforce a sliding-window cap on `POST /v1/pair`.
    pub fn check_start(&self, now_ms: i64) -> AppResult<()> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| AppError::Internal("pairing limiter lock poisoned".to_string()))?;
        let cutoff = now_ms.saturating_sub(START_WINDOW_MS);
        while let Some(&front) = state.start_times.front() {
            if front <= cutoff {
                state.start_times.pop_front();
            } else {
                break;
            }
        }
        if state.start_times.len() >= MAX_START_PER_WINDOW {
            let oldest = state.start_times.front().copied().unwrap_or(now_ms);
            let wait_ms = oldest.saturating_add(START_WINDOW_MS).saturating_sub(now_ms);
            let retry_after = ceil_secs(wait_ms).max(1);
            return Err(AppError::RateLimited {
                retry_after_secs: retry_after,
            });
        }
        state.start_times.push_back(now_ms);
        Ok(())
    }

    /// Enforce the per-`device_code_hash` minimum polling interval for
    /// already-tracked active pairings without inserting unknown hashes.
    ///
    /// Unknown hashes are never added here, so an unauthenticated caller
    /// spraying random `device_code` values (even concurrently or cancelling
    /// requests mid-flight) cannot fill `last_poll_by_hash` and lock out
    /// legitimate TV pairings.
    pub fn check_tracked_poll(&self, device_code_hash: &str, now_ms: i64) -> AppResult<()> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| AppError::Internal("pairing limiter lock poisoned".to_string()))?;

        if let Some(last_ms) = state.last_poll_by_hash.get_mut(device_code_hash) {
            let elapsed = now_ms.saturating_sub(*last_ms);
            if elapsed < self.poll_interval_ms {
                let remaining = self.poll_interval_ms.saturating_sub(elapsed.max(0));
                return Err(AppError::RateLimited {
                    retry_after_secs: ceil_secs(remaining).max(1),
                });
            }
            *last_ms = now_ms;
        }
        Ok(())
    }

    /// Record a confirmed active pairing's poll timestamp so subsequent polls
    /// within the minimum interval are rate-limited.
    ///
    /// Bounds map size to [`MAX_TRACKED_POLL_KEYS`] by purging stale entries
    /// first and, if still full, evicting the oldest tracked entry.
    pub fn record_poll(&self, device_code_hash: &str, now_ms: i64) -> AppResult<()> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| AppError::Internal("pairing limiter lock poisoned".to_string()))?;

        if let Some(existing) = state.last_poll_by_hash.get_mut(device_code_hash) {
            *existing = now_ms;
            return Ok(());
        }

        if state.last_poll_by_hash.len() >= MAX_TRACKED_POLL_KEYS {
            let stale_before = now_ms.saturating_sub(POLL_TRACK_STALE_MS);
            state
                .last_poll_by_hash
                .retain(|_, ts| *ts >= stale_before);
            if state.last_poll_by_hash.len() >= MAX_TRACKED_POLL_KEYS
                && let Some(oldest_key) = state
                    .last_poll_by_hash
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| k.clone())
            {
                state.last_poll_by_hash.remove(&oldest_key);
            }
        }

        state
            .last_poll_by_hash
            .insert(device_code_hash.to_string(), now_ms);
        Ok(())
    }

    /// Drop tracking state for a pairing once it has been claimed, expired,
    /// locked, or found absent.
    pub fn forget_poll(&self, device_code_hash: &str) {
        if let Ok(mut state) = self.inner.lock() {
            state.last_poll_by_hash.remove(device_code_hash);
        }
    }
}

fn ceil_secs(ms: i64) -> u64 {
    let positive = u64::try_from(ms.max(0)).unwrap_or(0);
    positive.div_ceil(1000)
}

/// Optional JSON body accepted by `POST /v1/pair` (empty body is also valid).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairStartRequest {}

#[derive(Debug, Serialize)]
struct PairStartResponse {
    device_code: String,
    user_code: String,
    verify_url: String,
    expires_in: u64,
    interval: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairPollRequest {
    device_code: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum PairPollResponse {
    Pending {
        interval: u64,
    },
    Approved {
        device_id: i64,
        device_name: String,
        device_token: String,
    },
}

/// `POST /v1/pair` — begin a TV device-code pairing flow.
pub async fn start_pairing(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Response> {
    if body.len() > MAX_PAIR_BODY_BYTES {
        return Err(AppError::BadRequest("request body too large".to_string()));
    }
    if !body.is_empty() {
        let _req: PairStartRequest = serde_json::from_slice(&body)
            .map_err(|e| AppError::BadRequest(format!("invalid JSON body: {e}")))?;
    }

    let now_ms = state.clock.now_ms();
    state.pair_limiter.check_start(now_ms)?;

    let started = state.db.start_pairing(now_ms, PAIRING_TTL_MS).await?;
    let verify_url = build_verify_url(&headers);

    let payload = PairStartResponse {
        device_code: started.device_code.expose().to_string(),
        user_code: started.user_code,
        verify_url,
        expires_in: PAIRING_TTL_SECS,
        interval: state.pair_limiter.poll_interval_secs(),
    };
    Ok(no_store_json(StatusCode::OK, payload))
}

/// `POST /v1/pair/poll` — poll a pairing using the secret `device_code`.
pub async fn poll_pairing(
    State(state): State<AppState>,
    body: Bytes,
) -> AppResult<Response> {
    if body.len() > MAX_PAIR_BODY_BYTES {
        return Err(AppError::BadRequest("request body too large".to_string()));
    }
    let req: PairPollRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::BadRequest(format!("invalid JSON body: {e}")))?;
    let code = req.device_code.trim();
    if code.is_empty() || code.len() > MAX_DEVICE_CODE_LEN {
        return Err(AppError::BadRequest(
            "device_code must be a non-empty string".to_string(),
        ));
    }

    let device_code_hash = sha256_hex(code.as_bytes());
    let now_ms = state.clock.now_ms();
    state
        .pair_limiter
        .check_tracked_poll(&device_code_hash, now_ms)?;

    match state.db.poll_pairing(&device_code_hash, now_ms).await {
        Ok(PollOutcome::Pending) => {
            state.pair_limiter.record_poll(&device_code_hash, now_ms)?;
            Ok(no_store_json(
                StatusCode::OK,
                PairPollResponse::Pending {
                    interval: state.pair_limiter.poll_interval_secs(),
                },
            ))
        }
        Ok(PollOutcome::Approved {
            device_id,
            device_name,
            device_token,
        }) => {
            state.pair_limiter.forget_poll(&device_code_hash);
            Ok(no_store_json(
                StatusCode::OK,
                PairPollResponse::Approved {
                    device_id,
                    device_name,
                    device_token: device_token.expose().to_string(),
                },
            ))
        }
        Err(err) => {
            match err {
                AppError::PairingExpired | AppError::PairingLocked | AppError::NotFound => {
                    state.pair_limiter.forget_poll(&device_code_hash);
                }
                AppError::Config(_)
                | AppError::Db(_)
                | AppError::Migrate(_)
                | AppError::Io(_)
                | AppError::Crypto(_)
                | AppError::BadRequest(_)
                | AppError::Unauthorized
                | AppError::NeedsRelink
                | AppError::PairingAlreadyApproved
                | AppError::RateLimited { .. }
                | AppError::Upstream(_)
                | AppError::Internal(_) => {}
            }
            Err(err)
        }
    }
}

fn no_store_json<T: Serialize>(status: StatusCode, body: T) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Build the approval URL from a validated `Host` header, or fall back to
/// `"/pair"` when absent or syntactically unsafe.
fn build_verify_url(headers: &HeaderMap) -> String {
    let Some(host) = headers.get(HOST).and_then(|v| v.to_str().ok()) else {
        return "/pair".to_string();
    };
    let host = host.trim();
    if is_safe_host_header(host) {
        format!("http://{host}/pair")
    } else {
        "/pair".to_string()
    }
}

fn is_safe_host_header(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && host.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_url_validates_host_header() {
        let mut headers = HeaderMap::new();
        assert_eq!(build_verify_url(&headers), "/pair");

        headers.insert(HOST, HeaderValue::from_static("192.168.1.50:8080"));
        assert_eq!(build_verify_url(&headers), "http://192.168.1.50:8080/pair");

        headers.insert(HOST, HeaderValue::from_static("evil.example/foo@bar"));
        assert_eq!(build_verify_url(&headers), "/pair");
    }

    #[test]
    fn rate_limiter_enforces_poll_interval_and_start_burst() {
        let limiter = PairingRateLimiter::new(5);
        let t0 = 1_000_000;

        // First poll passes immediately; after recording a real pending pairing,
        // an immediate repeat fails with 429.
        limiter.check_tracked_poll("hash1", t0).expect("first poll");
        limiter.record_poll("hash1", t0).expect("record");
        let err = limiter
            .check_tracked_poll("hash1", t0 + 1_000)
            .expect_err("too fast");
        assert_eq!(err.code(), "rate_limited");
        // After 5s it passes again and refreshes the timestamp.
        limiter
            .check_tracked_poll("hash1", t0 + 5_000)
            .expect("after interval");
        let err = limiter
            .check_tracked_poll("hash1", t0 + 6_000)
            .expect_err("too fast after refresh");
        assert_eq!(err.code(), "rate_limited");

        // Start burst allows MAX_START_PER_WINDOW then rejects until window slides.
        for i in 0..MAX_START_PER_WINDOW {
            limiter
                .check_start(t0 + i64::try_from(i).unwrap())
                .expect("start within burst");
        }
        let err = limiter.check_start(t0 + 100).expect_err("over burst");
        assert_eq!(err.code(), "rate_limited");
        limiter
            .check_start(t0 + START_WINDOW_MS + 1)
            .expect("after window");
    }

    #[test]
    fn rate_limiter_ignores_unknown_hashes_and_bounds_recorded_keys() {
        let limiter = PairingRateLimiter::new(5);
        let t0 = 1_000_000;

        // Checking unknown hashes never inserts entries.
        for i in 0..(MAX_TRACKED_POLL_KEYS + 64) {
            limiter
                .check_tracked_poll(&format!("unknown-{i}"), t0)
                .expect("unknown pass");
        }
        assert_eq!(limiter.inner.lock().unwrap().last_poll_by_hash.len(), 0);

        // Recording more than MAX_TRACKED_POLL_KEYS evicts the oldest entry and stays bounded.
        for i in 0..(MAX_TRACKED_POLL_KEYS + 16) {
            limiter
                .record_poll(&format!("real-{i}"), t0 + i64::try_from(i).unwrap())
                .expect("record");
        }
        assert_eq!(
            limiter.inner.lock().unwrap().last_poll_by_hash.len(),
            MAX_TRACKED_POLL_KEYS
        );
    }
}
