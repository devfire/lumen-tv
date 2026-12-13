//! Retry/deadline policy, cancellable timeouts, `Retry-After` parsing, and
//! single-refresh bearer acquisition for Google Photos upstream calls.

use std::time::{Duration, SystemTime};

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::crypto::SecretText;

use crate::providers::OriginError;

use super::super::auth::{AccountAuth, AuthError};
use super::{GoogleApi, PHOTOS_USER_AGENT};

/// Retry/deadline policy for idempotent upstream requests.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub max_attempts: usize,
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub per_attempt_timeout: Duration,
    pub overall_deadline: Duration,
    pub use_jitter: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(4),
            per_attempt_timeout: Duration::from_secs(9),
            overall_deadline: Duration::from_secs(30),
            use_jitter: true,
        }
    }
}

impl RetryPolicy {
    /// Default policy for library page RPCs (larger payloads, 60s overall).
    pub fn library_default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(4),
            per_attempt_timeout: Duration::from_secs(18),
            overall_deadline: Duration::from_secs(60),
            use_jitter: true,
        }
    }

    /// Compute full-jittered exponential backoff for 0-based `attempt`.
    pub(crate) fn backoff_delay(&self, attempt: usize) -> Duration {
        let shift = u32::try_from(attempt.min(16)).unwrap_or(16);
        let exp = self
            .base_delay
            .saturating_mul(1u32.checked_shl(shift).unwrap_or(u32::MAX));
        let capped = exp.min(self.max_delay);
        if !self.use_jitter || capped.is_zero() {
            return capped;
        }
        let capped_ms = u64::try_from(capped.as_millis()).unwrap_or(u64::MAX);
        if capped_ms == 0 {
            return Duration::ZERO;
        }
        let mut raw = [0u8; 8];
        let jitter_ms = if getrandom::fill(&mut raw).is_ok() {
            u64::from_le_bytes(raw) % (capped_ms.saturating_add(1))
        } else {
            capped_ms / 2
        };
        Duration::from_millis(jitter_ms)
    }
}

/// Parse an HTTP `Retry-After` header (delta-seconds or HTTP-date).
pub fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let trimmed = value.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let target = httpdate::parse_http_date(trimmed).ok()?;
    Some(target.duration_since(now).unwrap_or(Duration::ZERO))
}

pub(super) fn retry_after_header(resp: &reqwest::Response) -> Option<Duration> {
    resp.headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_retry_after(v, SystemTime::now()))
}

pub(super) fn is_retryable_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 429 | 502 | 503 | 504)
}

pub(super) enum CancellableTimeout<T> {
    Ready(T),
    TimedOut,
    Cancelled,
}

pub(super) async fn run_cancellable_timeout<F>(
    timeout: Duration,
    cancel: &CancellationToken,
    fut: F,
) -> CancellableTimeout<F::Output>
where
    F: std::future::Future,
{
    if cancel.is_cancelled() {
        return CancellableTimeout::Cancelled;
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => CancellableTimeout::Cancelled,
        res = tokio::time::timeout(timeout, fut) => match res {
            Ok(v) => CancellableTimeout::Ready(v),
            Err(_) => CancellableTimeout::TimedOut,
        },
    }
}

pub(super) fn remaining_until(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BackoffOutcome {
    Slept,
    DeadlineExceeded,
    Cancelled,
}

/// Sleep for `delay` only if it fits strictly before `deadline`, waking
/// immediately if `cancel` is signalled.
pub(super) async fn sleep_within_deadline(
    delay: Duration,
    deadline: Instant,
    cancel: &CancellationToken,
) -> BackoffOutcome {
    if cancel.is_cancelled() {
        return BackoffOutcome::Cancelled;
    }
    let Some(remaining) = remaining_until(deadline) else {
        return BackoffOutcome::DeadlineExceeded;
    };
    if delay >= remaining {
        return BackoffOutcome::DeadlineExceeded;
    }
    if !delay.is_zero() {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return BackoffOutcome::Cancelled,
            () = tokio::time::sleep(delay) => {}
        }
    }
    BackoffOutcome::Slept
}

/// Which bearer operation timed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BearerOp {
    Mint,
    Refresh,
}

impl BearerOp {
    pub(super) fn timeout_message(self) -> &'static str {
        match self {
            Self::Mint => "bearer mint timed out",
            Self::Refresh => "bearer refresh timed out",
        }
    }
}

pub(super) enum BearerError {
    Auth(AuthError),
    TimedOut(BearerOp),
    Cancelled,
}

/// Enforces the single-refresh-per-request invariant on HTTP 401 so a request
/// can refresh a stale bearer at most once and never re-mints on later retries.
pub(super) enum BearerRefreshState {
    Initial,
    NeedsRefresh(SecretText),
    Refreshed,
}

impl BearerRefreshState {
    pub(super) fn new() -> Self {
        Self::Initial
    }

    pub(super) fn has_refreshed(&self) -> bool {
        matches!(self, Self::Refreshed)
    }

    /// Record a 401 response for `bearer`. Returns `true` if the caller should
    /// retry immediately with a refreshed bearer, or `false` if this request
    /// already refreshed once.
    pub(super) fn on_unauthorized(&mut self, bearer: SecretText) -> bool {
        match self {
            Self::Initial => {
                *self = Self::NeedsRefresh(bearer);
                true
            }
            Self::NeedsRefresh(_) | Self::Refreshed => false,
        }
    }

    /// Acquire a bearer token (minting or refreshing once) within `timeout`
    /// while honouring `cancel`.
    pub(super) async fn acquire(
        &mut self,
        auth: &AccountAuth,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<SecretText, BearerError> {
        let state = std::mem::replace(self, Self::Initial);
        match state {
            Self::Initial => match run_cancellable_timeout(timeout, cancel, auth.bearer()).await {
                CancellableTimeout::Ready(res) => res.map_err(BearerError::Auth),
                CancellableTimeout::TimedOut => Err(BearerError::TimedOut(BearerOp::Mint)),
                CancellableTimeout::Cancelled => Err(BearerError::Cancelled),
            },
            Self::NeedsRefresh(failed) => {
                *self = Self::Refreshed;
                match run_cancellable_timeout(timeout, cancel, auth.refresh(&failed)).await {
                    CancellableTimeout::Ready(res) => res.map_err(BearerError::Auth),
                    CancellableTimeout::TimedOut => Err(BearerError::TimedOut(BearerOp::Refresh)),
                    CancellableTimeout::Cancelled => Err(BearerError::Cancelled),
                }
            }
            Self::Refreshed => {
                *self = Self::Refreshed;
                match run_cancellable_timeout(timeout, cancel, auth.bearer()).await {
                    CancellableTimeout::Ready(res) => res.map_err(BearerError::Auth),
                    CancellableTimeout::TimedOut => Err(BearerError::TimedOut(BearerOp::Mint)),
                    CancellableTimeout::Cancelled => Err(BearerError::Cancelled),
                }
            }
        }
    }
}

/// Response from [`GoogleApi::send_authenticated_get`]: the terminal upstream
/// response (401 refresh exhausted, retryable status exhausted, or a
/// `Retry-After` backoff that would pass `deadline`), for the caller to map
/// to its own semantics.
pub(super) struct AuthenticatedGet {
    pub(super) resp: reqwest::Response,
    pub(super) retry_after_exceeded_deadline: bool,
}

impl GoogleApi {
    /// Authenticated GET with deadline, bearer acquisition, single-flight
    /// 401 refresh, transport/timeout retries, and `Retry-After` backoff.
    /// `label` prefixes Upstream error messages (e.g. `"thumbnail request"`).
    pub(super) async fn send_authenticated_get(
        &self,
        auth: &AccountAuth,
        url: &str,
        deadline: Instant,
        cancel: &CancellationToken,
        label: &str,
    ) -> Result<AuthenticatedGet, OriginError> {
        let policy = self.retry_policy;
        let max_attempts = policy.max_attempts.max(1);
        let mut bearer_state = BearerRefreshState::new();
        let mut attempt = 0usize;
        loop {
            if cancel.is_cancelled() {
                return Err(OriginError::Cancelled);
            }
            let remaining = remaining_until(deadline).ok_or_else(|| {
                OriginError::Upstream(format!("{label} exceeded overall deadline"))
            })?;
            let bearer = match bearer_state
                .acquire(auth, remaining.min(policy.per_attempt_timeout), cancel)
                .await
            {
                Ok(bearer) => bearer,
                Err(BearerError::Auth(err)) => {
                    return Err(if err.is_relink() {
                        OriginError::NeedsRelink
                    } else {
                        OriginError::Upstream(err.to_string())
                    });
                }
                Err(BearerError::TimedOut(op)) => {
                    return Err(OriginError::Upstream(op.timeout_message().to_string()));
                }
                Err(BearerError::Cancelled) => return Err(OriginError::Cancelled),
            };
            let remaining = remaining_until(deadline).ok_or_else(|| {
                OriginError::Upstream(format!("{label} exceeded overall deadline"))
            })?;
            let send_res = run_cancellable_timeout(
                remaining.min(policy.per_attempt_timeout),
                cancel,
                self.client
                    .get(url)
                    .timeout(remaining)
                    .header("authorization", format!("Bearer {}", bearer.expose()))
                    .header("user-agent", PHOTOS_USER_AGENT)
                    .send(),
            )
            .await;
            let resp = match send_res {
                CancellableTimeout::Cancelled => return Err(OriginError::Cancelled),
                CancellableTimeout::Ready(Ok(resp)) => resp,
                CancellableTimeout::Ready(Err(e)) => {
                    if attempt + 1 < max_attempts {
                        match sleep_within_deadline(policy.backoff_delay(attempt), deadline, cancel)
                            .await
                        {
                            BackoffOutcome::Slept => {
                                attempt += 1;
                                continue;
                            }
                            BackoffOutcome::Cancelled => return Err(OriginError::Cancelled),
                            BackoffOutcome::DeadlineExceeded => {
                                return Err(OriginError::Upstream(format!(
                                    "{label} failed before deadline: {e}"
                                )));
                            }
                        }
                    }
                    return Err(OriginError::Upstream(format!("{label} failed: {e}")));
                }
                CancellableTimeout::TimedOut => {
                    if attempt + 1 < max_attempts {
                        match sleep_within_deadline(policy.backoff_delay(attempt), deadline, cancel)
                            .await
                        {
                            BackoffOutcome::Slept => {
                                attempt += 1;
                                continue;
                            }
                            BackoffOutcome::Cancelled => return Err(OriginError::Cancelled),
                            BackoffOutcome::DeadlineExceeded => {
                                return Err(OriginError::Upstream(format!(
                                    "{label} exceeded overall deadline"
                                )));
                            }
                        }
                    }
                    return Err(OriginError::Upstream(format!("{label} timed out")));
                }
            };
            let status = resp.status();
            if status.as_u16() == 401 && bearer_state.on_unauthorized(bearer) {
                continue;
            }
            if is_retryable_status(status) && attempt + 1 < max_attempts {
                let delay =
                    retry_after_header(&resp).unwrap_or_else(|| policy.backoff_delay(attempt));
                match sleep_within_deadline(delay, deadline, cancel).await {
                    BackoffOutcome::Slept => {
                        attempt += 1;
                        continue;
                    }
                    BackoffOutcome::Cancelled => return Err(OriginError::Cancelled),
                    BackoffOutcome::DeadlineExceeded => {
                        return Ok(AuthenticatedGet {
                            resp,
                            retry_after_exceeded_deadline: true,
                        });
                    }
                }
            }
            return Ok(AuthenticatedGet {
                resp,
                retry_after_exceeded_deadline: false,
            });
        }
    }
}
