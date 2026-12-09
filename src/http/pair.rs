//! Device-code pairing HTTP endpoints (`POST /v1/pair` and `POST /v1/pair/poll`)
//! plus in-memory bounded rate limiting backed by the shared [`Clock`].

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::extract::rejection::BytesRejection;
use axum::http::header::{CACHE_CONTROL, HOST};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::crypto::{SecretText, sha256_hex};
use crate::db::devices::{
    PAIRING_POLL_INTERVAL_SECS, PAIRING_TTL_MS, PAIRING_TTL_SECS, PollOutcome,
};
use crate::error::{AppError, AppResult};

use super::{
    AppState, PeerIp, has_content_type, is_cross_origin_browser_request, parse_validated_host,
};

const MAX_DEVICE_CODE_LEN: usize = 128;
/// Maximum `POST /v1/pair` starts per peer IP per sliding window.
/// Set to 5/min so even continuous flooding from one LAN host creates at most
/// 50 rows over the 10-minute pairing TTL, staying below `PAIRING_MAX_ACTIVE` (64).
pub const MAX_START_PER_IP_PER_WINDOW: usize = 5;
/// Global backstop on `POST /v1/pair` starts across all peer IPs per window.
pub const MAX_START_GLOBAL_PER_WINDOW: usize = 30;
const START_WINDOW_MS: i64 = 60_000;
/// Maximum distinct peer IPs tracked simultaneously in `start_times_by_ip`.
pub const MAX_TRACKED_START_IPS: usize = 1024;
pub const MAX_TRACKED_POLL_KEYS: usize = 1024;
const POLL_TRACK_STALE_MS: i64 = 15 * 60 * 1000;

/// Bounded, clock-injected rate limiter for pairing start and poll endpoints.
/// Uses `std::sync::Mutex` with microsecond-short critical sections (never held
/// across `.await`).
#[derive(Clone)]
pub struct PairingRateLimiter {
    inner: Arc<Mutex<LimiterState>>,
    poll_interval_ms: i64,
    max_starts_per_ip: usize,
    max_starts_global: usize,
    start_window_ms: i64,
}

struct LimiterState {
    start_times_by_ip: HashMap<IpAddr, VecDeque<i64>>,
    global_start_times: VecDeque<i64>,
    last_poll_by_hash: HashMap<String, i64>,
}

impl Default for PairingRateLimiter {
    fn default() -> Self {
        Self::new(PAIRING_POLL_INTERVAL_SECS)
    }
}

impl PairingRateLimiter {
    pub fn new(poll_interval_secs: u64) -> Self {
        Self::with_start_limits(
            poll_interval_secs,
            MAX_START_PER_IP_PER_WINDOW,
            MAX_START_GLOBAL_PER_WINDOW,
            START_WINDOW_MS,
        )
    }

    pub fn with_start_limits(
        poll_interval_secs: u64,
        max_starts_per_ip: usize,
        max_starts_global: usize,
        start_window_ms: i64,
    ) -> Self {
        let poll_interval_ms =
            i64::try_from(poll_interval_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
        Self {
            inner: Arc::new(Mutex::new(LimiterState {
                start_times_by_ip: HashMap::new(),
                global_start_times: VecDeque::new(),
                last_poll_by_hash: HashMap::new(),
            })),
            poll_interval_ms,
            max_starts_per_ip: max_starts_per_ip.max(1),
            max_starts_global: max_starts_global.max(1),
            start_window_ms: start_window_ms.max(1000),
        }
    }

    pub fn poll_interval_secs(&self) -> u64 {
        u64::try_from(self.poll_interval_ms.max(0)).unwrap_or(0) / 1000
    }

    /// Enforce per-peer-IP and global sliding-window caps on `POST /v1/pair`.
    ///
    /// Checking the per-IP cap before updating the global window ensures a
    /// single flooding LAN host can never exhaust the global backstop and
    /// lock out legitimate TVs on other IP addresses.
    pub fn check_start(&self, peer_ip: IpAddr, now_ms: i64) -> AppResult<()> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| AppError::Internal("pairing limiter lock poisoned".to_string()))?;
        let cutoff = now_ms.saturating_sub(self.start_window_ms);

        prune_timestamps(&mut state.global_start_times, cutoff);

        let remove_empty = if let Some(ip_times) = state.start_times_by_ip.get_mut(&peer_ip) {
            prune_timestamps(ip_times, cutoff);
            if ip_times.len() >= self.max_starts_per_ip {
                let oldest = ip_times.front().copied().unwrap_or(now_ms);
                let wait_ms = oldest
                    .saturating_add(self.start_window_ms)
                    .saturating_sub(now_ms);
                return Err(AppError::RateLimited {
                    retry_after_secs: ceil_secs(wait_ms).max(1),
                });
            }
            ip_times.is_empty()
        } else {
            false
        };
        if remove_empty {
            state.start_times_by_ip.remove(&peer_ip);
        }

        if state.global_start_times.len() >= self.max_starts_global {
            let oldest = state.global_start_times.front().copied().unwrap_or(now_ms);
            let wait_ms = oldest
                .saturating_add(self.start_window_ms)
                .saturating_sub(now_ms);
            return Err(AppError::RateLimited {
                retry_after_secs: ceil_secs(wait_ms).max(1),
            });
        }

        if !state.start_times_by_ip.contains_key(&peer_ip)
            && state.start_times_by_ip.len() >= MAX_TRACKED_START_IPS
        {
            state.start_times_by_ip.retain(|_, q| {
                prune_timestamps(q, cutoff);
                !q.is_empty()
            });
            if state.start_times_by_ip.len() >= MAX_TRACKED_START_IPS
                && let Some(oldest_ip) = state
                    .start_times_by_ip
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(i64::MIN))
                    .map(|(ip, _)| *ip)
            {
                state.start_times_by_ip.remove(&oldest_ip);
            }
        }

        state
            .start_times_by_ip
            .entry(peer_ip)
            .or_default()
            .push_back(now_ms);
        state.global_start_times.push_back(now_ms);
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
            state.last_poll_by_hash.retain(|_, ts| *ts >= stale_before);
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

fn prune_timestamps(q: &mut VecDeque<i64>, cutoff: i64) {
    while let Some(&front) = q.front() {
        if front <= cutoff {
            q.pop_front();
        } else {
            break;
        }
    }
}

fn ceil_secs(ms: i64) -> u64 {
    let positive = u64::try_from(ms.max(0)).unwrap_or(0);
    positive.div_ceil(1000)
}

fn serialize_secret_text<S>(secret: &SecretText, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(secret.expose())
}

fn deserialize_secret_text<'de, D>(deserializer: D) -> Result<SecretText, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(SecretText::new)
}

/// Optional JSON body accepted by `POST /v1/pair` (empty body is also valid).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairStartRequest {}

#[derive(Serialize)]
struct PairStartResponse {
    #[serde(serialize_with = "serialize_secret_text")]
    device_code: SecretText,
    user_code: String,
    verify_url: String,
    verify_url_complete: String,
    expires_in: u64,
    interval: u64,
}

impl fmt::Debug for PairStartResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            device_code,
            user_code,
            verify_url,
            verify_url_complete,
            expires_in,
            interval,
        } = self;
        f.debug_struct("PairStartResponse")
            .field("device_code", device_code)
            .field("user_code", user_code)
            .field("verify_url", verify_url)
            .field("verify_url_complete", verify_url_complete)
            .field("expires_in", expires_in)
            .field("interval", interval)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairPollRequest {
    #[serde(deserialize_with = "deserialize_secret_text")]
    device_code: SecretText,
}

impl fmt::Debug for PairPollRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { device_code } = self;
        f.debug_struct("PairPollRequest")
            .field("device_code", device_code)
            .finish()
    }
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum PairPollResponse {
    Pending {
        interval: u64,
    },
    Approved {
        device_id: i64,
        device_name: String,
        #[serde(serialize_with = "serialize_secret_text")]
        device_token: SecretText,
    },
}

impl fmt::Debug for PairPollResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending { interval } => f
                .debug_struct("Pending")
                .field("interval", interval)
                .finish(),
            Self::Approved {
                device_id,
                device_name,
                device_token,
            } => f
                .debug_struct("Approved")
                .field("device_id", device_id)
                .field("device_name", device_name)
                .field("device_token", device_token)
                .finish(),
        }
    }
}

fn extract_pair_body(body: Result<Bytes, BytesRejection>) -> AppResult<Bytes> {
    body.map_err(|rejection| {
        if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
            AppError::PayloadTooLarge("request body too large".to_string())
        } else {
            AppError::BadRequest(rejection.body_text())
        }
    })
}

/// `POST /v1/pair` — begin a TV device-code pairing flow.
pub async fn start_pairing(
    State(state): State<AppState>,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> AppResult<Response> {
    if is_cross_origin_browser_request(&headers) {
        // Native TV clients send neither header; log values (never secrets)
        // so a misclassified client is diagnosable from server logs.
        tracing::warn!(
            origin = ?headers.get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok()),
            host = ?headers.get(axum::http::header::HOST).and_then(|v| v.to_str().ok()),
            sec_fetch_site = ?headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()),
            "rejected cross-origin POST /v1/pair"
        );
        return Err(AppError::Forbidden(
            "cross-origin request rejected".to_string(),
        ));
    }
    let body = extract_pair_body(body)?;
    if !body.is_empty() {
        if !has_content_type(&headers, "application/json") {
            return Err(AppError::UnsupportedMediaType(
                "Content-Type must be application/json".to_string(),
            ));
        }
        let _req: PairStartRequest = serde_json::from_slice(&body)
            .map_err(|e| AppError::BadRequest(format!("invalid JSON body: {e}")))?;
    }

    let now_ms = state.clock.now_ms();
    state.pair_limiter.check_start(peer_ip, now_ms)?;

    let started = state.db.start_pairing(now_ms, PAIRING_TTL_MS).await?;
    let verify_url = build_verify_url(&headers);
    let verify_url_complete = format!("{verify_url}?code={}", started.user_code);

    let payload = PairStartResponse {
        device_code: started.device_code,
        user_code: started.user_code,
        verify_url,
        verify_url_complete,
        expires_in: PAIRING_TTL_SECS,
        interval: state.pair_limiter.poll_interval_secs(),
    };
    Ok(no_store_json(StatusCode::OK, payload))
}

/// `POST /v1/pair/poll` — poll a pairing using the secret `device_code`.
pub async fn poll_pairing(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> AppResult<Response> {
    if is_cross_origin_browser_request(&headers) {
        tracing::warn!(
            origin = ?headers.get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok()),
            host = ?headers.get(axum::http::header::HOST).and_then(|v| v.to_str().ok()),
            sec_fetch_site = ?headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()),
            "rejected cross-origin POST /v1/pair/poll"
        );
        return Err(AppError::Forbidden(
            "cross-origin request rejected".to_string(),
        ));
    }
    if !has_content_type(&headers, "application/json") {
        return Err(AppError::UnsupportedMediaType(
            "Content-Type must be application/json".to_string(),
        ));
    }
    let body = extract_pair_body(body)?;
    let req: PairPollRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::BadRequest(format!("invalid JSON body: {e}")))?;
    let code = req.device_code.expose().trim();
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
                    device_token,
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
                | AppError::Forbidden(_)
                | AppError::Unauthorized(_)
                | AppError::MethodNotAllowed
                | AppError::PayloadTooLarge(_)
                | AppError::UnsupportedMediaType(_)
                | AppError::NeedsRelink
                | AppError::SyncConflict
                | AppError::SyncTokenRejected(_)
                | AppError::Cancelled
                | AppError::CacheLocked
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

/// Build the approval URL from a strictly validated `Host` header
/// (`axum::http::uri::Authority`), or fall back to `"/pair"` when absent or
/// syntactically invalid.
fn build_verify_url(headers: &HeaderMap) -> String {
    let Some(host) = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_validated_host)
    else {
        return "/pair".to_string();
    };
    format!("http://{host}/pair")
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

        headers.insert(HOST, HeaderValue::from_static("[::1]:8080"));
        assert_eq!(build_verify_url(&headers), "http://[::1]:8080/pair");

        for bad in [
            "evil.example/foo@bar",
            ":::][[",
            "user@192.168.1.50:8080",
            "192.168.1.50:99999",
        ] {
            headers.insert(HOST, HeaderValue::from_static(bad));
            assert_eq!(build_verify_url(&headers), "/pair", "host={bad}");
        }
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

        // Start burst allows MAX_START_PER_IP_PER_WINDOW per IP then rejects until window slides.
        let ip_a = IpAddr::from([192, 168, 1, 10]);
        let ip_b = IpAddr::from([192, 168, 1, 20]);
        for i in 0..MAX_START_PER_IP_PER_WINDOW {
            limiter
                .check_start(ip_a, t0 + i64::try_from(i).unwrap())
                .expect("start within per-IP burst");
        }
        let err = limiter
            .check_start(ip_a, t0 + 100)
            .expect_err("over per-IP burst");
        assert_eq!(err.code(), "rate_limited");
        // Another LAN host is NOT blocked by ip_a hitting its per-IP cap.
        limiter
            .check_start(ip_b, t0 + 100)
            .expect("other IP unaffected");
        limiter
            .check_start(ip_a, t0 + START_WINDOW_MS + 1)
            .expect("after window");
    }

    #[test]
    fn start_limiter_enforces_global_backstop_and_bounds_tracked_ips() {
        let limiter = PairingRateLimiter::with_start_limits(5, 2, 5, START_WINDOW_MS);
        let t0 = 1_000_000;

        // Three distinct IPs hit the global cap of 5 (2 + 2 + 1).
        for host in 1u8..=2 {
            let ip = IpAddr::from([10, 0, 0, host]);
            limiter.check_start(ip, t0).expect("1");
            limiter.check_start(ip, t0 + 1).expect("2");
            // Extra requests from a capped IP must NOT consume global slots.
            assert_eq!(
                limiter.check_start(ip, t0 + 2).expect_err("per-ip").code(),
                "rate_limited"
            );
        }
        let ip3 = IpAddr::from([10, 0, 0, 3]);
        limiter.check_start(ip3, t0 + 3).expect("5th global");
        let ip4 = IpAddr::from([10, 0, 0, 4]);
        assert_eq!(
            limiter
                .check_start(ip4, t0 + 4)
                .expect_err("global backstop")
                .code(),
            "rate_limited"
        );
        // Recovers after sliding window elapses.
        limiter
            .check_start(ip4, t0 + START_WINDOW_MS + 1)
            .expect("recovered after window");

        // Tracking map stays bounded to MAX_TRACKED_START_IPS.
        let wide = PairingRateLimiter::with_start_limits(
            5,
            2,
            MAX_TRACKED_START_IPS + 64,
            START_WINDOW_MS,
        );
        for i in 0..(MAX_TRACKED_START_IPS + 32) {
            let ip = IpAddr::from([
                10,
                u8::try_from((i >> 16) & 0xff).unwrap(),
                u8::try_from((i >> 8) & 0xff).unwrap(),
                u8::try_from(i & 0xff).unwrap(),
            ]);
            wide.check_start(ip, t0 + i64::try_from(i).unwrap())
                .expect("within wide global");
        }
        assert!(
            wide.inner.lock().unwrap().start_times_by_ip.len() <= MAX_TRACKED_START_IPS,
            "start_times_by_ip must stay bounded"
        );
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

    #[test]
    fn pairing_dtos_redact_secrets_and_lengths_in_debug() {
        let secret_code = "device-code-secret-value-43-chars-xxxxxxxxx";
        let secret_token = "device-token-secret-value-47-chars-xxxxxxxxxxxx";

        let start = PairStartResponse {
            device_code: SecretText::new(secret_code),
            user_code: "ABCD-EFGH".to_string(),
            verify_url: "http://localhost:8080/pair".to_string(),
            verify_url_complete: "http://localhost:8080/pair?code=ABCD-EFGH".to_string(),
            expires_in: 600,
            interval: 5,
        };
        let start_dbg = format!("{start:?}");
        assert!(
            !start_dbg.contains(secret_code),
            "PairStartResponse Debug leaked device_code: {start_dbg}"
        );
        assert!(
            !start_dbg.contains(&secret_code.len().to_string()),
            "PairStartResponse Debug leaked device_code length: {start_dbg}"
        );
        assert!(start_dbg.contains("SecretText([redacted])"));

        let poll_req: PairPollRequest =
            serde_json::from_str(&format!(r#"{{"device_code":"{secret_code}"}}"#))
                .expect("deserialize poll request");
        assert_eq!(poll_req.device_code.expose(), secret_code);
        let req_dbg = format!("{poll_req:?}");
        assert!(
            !req_dbg.contains(secret_code),
            "PairPollRequest Debug leaked device_code: {req_dbg}"
        );
        assert!(
            !req_dbg.contains(&secret_code.len().to_string()),
            "PairPollRequest Debug leaked device_code length: {req_dbg}"
        );
        assert!(req_dbg.contains("SecretText([redacted])"));

        let approved = PairPollResponse::Approved {
            device_id: 7,
            device_name: "Living Room TV".to_string(),
            device_token: SecretText::new(secret_token),
        };
        let approved_dbg = format!("{approved:?}");
        assert!(
            !approved_dbg.contains(secret_token),
            "PairPollResponse::Approved Debug leaked device_token: {approved_dbg}"
        );
        assert!(
            !approved_dbg.contains(&secret_token.len().to_string()),
            "PairPollResponse::Approved Debug leaked device_token length: {approved_dbg}"
        );
        assert!(approved_dbg.contains("SecretText([redacted])"));

        // Verify JSON wire format is unchanged.
        let start_json = serde_json::to_value(&start).expect("serialize start");
        assert_eq!(start_json["device_code"], secret_code);
        let approved_json = serde_json::to_value(&approved).expect("serialize approved");
        assert_eq!(approved_json["status"], "approved");
        assert_eq!(approved_json["device_token"], secret_token);

        let pending = PairPollResponse::Pending { interval: 5 };
        let pending_dbg = format!("{pending:?}");
        assert!(pending_dbg.contains("Pending"));
        assert!(pending_dbg.contains("interval: 5"));
    }
}
