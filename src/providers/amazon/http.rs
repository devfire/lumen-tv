//! Shared HTTP retry, equal-jitter HTTP 429 backoff, cancellable timeouts, and
//! capped response-body readers for the Amazon Photos client.

use std::time::{Duration, SystemTime};

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::{AppError, AppResult};
use crate::providers::OriginError;
use crate::providers::google::api::{RetryPolicy, parse_retry_after};

pub(super) enum SendError {
    Cancelled,
    NeedsRelink,
    Upstream(String),
}

impl SendError {
    pub(super) fn into_app_error(self) -> AppError {
        match self {
            Self::Cancelled => AppError::Cancelled,
            Self::NeedsRelink => AppError::NeedsRelink,
            Self::Upstream(msg) => AppError::Upstream(msg),
        }
    }

    pub(super) fn into_origin_error(self) -> OriginError {
        match self {
            Self::Cancelled => OriginError::Cancelled,
            Self::NeedsRelink => OriginError::NeedsRelink,
            Self::Upstream(msg) => OriginError::Upstream(msg),
        }
    }
}

pub(super) enum Cancellable<T> {
    Ready(T),
    TimedOut,
    Cancelled,
}

pub(super) async fn run_cancellable_timeout<F, T>(
    duration: Duration,
    cancel: &CancellationToken,
    fut: F,
) -> Cancellable<T>
where
    F: std::future::Future<Output = T>,
{
    tokio::select! {
        biased;
        () = cancel.cancelled() => Cancellable::Cancelled,
        res = tokio::time::timeout(duration, fut) => res.map_or(Cancellable::TimedOut, Cancellable::Ready),
    }
}

pub(super) fn remaining_until(deadline: Instant) -> Option<Duration> {
    let now = Instant::now();
    (deadline > now).then(|| deadline.saturating_duration_since(now))
}

/// Whether a status condemns the account credential depends on the endpoint.
/// A per-item image `403`/redirect may be one forbidden node, while `401`
/// anywhere, or a sign-in redirect from an account-level endpoint, signals
/// expired cookies (#41).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthScope {
    Account,
    PerItem,
}

fn is_auth_failure(status: reqwest::StatusCode, scope: AuthScope) -> bool {
    match scope {
        AuthScope::Account => {
            status == reqwest::StatusCode::UNAUTHORIZED || status.is_redirection()
        }
        AuthScope::PerItem => status == reqwest::StatusCode::UNAUTHORIZED,
    }
}

fn is_retryable_status(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::TOO_MANY_REQUESTS
            | reqwest::StatusCode::BAD_GATEWAY
            | reqwest::StatusCode::SERVICE_UNAVAILABLE
            | reqwest::StatusCode::GATEWAY_TIMEOUT
    )
}

/// Equal-jitter exponential backoff (`half + rand(0..=half)`), ensuring HTTP
/// 429 retries always wait at least 50% of the target window instead of
/// rolling near-zero delays and re-triggering Amazon's rate limiter.
pub(super) fn equal_jitter_backoff(policy: RetryPolicy, attempt: usize) -> Duration {
    let shift = u32::try_from(attempt.min(16)).unwrap_or(16);
    let exp = policy
        .base_delay
        .saturating_mul(1u32.checked_shl(shift).unwrap_or(u32::MAX))
        .min(policy.max_delay);
    if !policy.use_jitter || exp.is_zero() {
        return exp;
    }
    let half_ms = u64::try_from((exp / 2).as_millis()).unwrap_or(u64::MAX);
    if half_ms == 0 {
        return exp;
    }
    let mut raw = [0u8; 8];
    let jitter_ms = if getrandom::fill(&mut raw).is_ok() {
        u64::from_le_bytes(raw) % (half_ms.saturating_add(1))
    } else {
        half_ms / 2
    };
    Duration::from_millis(half_ms.saturating_add(jitter_ms))
}

fn retry_after_or_backoff(
    headers: &reqwest::header::HeaderMap,
    status: reqwest::StatusCode,
    policy: RetryPolicy,
    attempt: usize,
) -> (Duration, bool) {
    if let Some(d) = headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_retry_after(v, SystemTime::now()))
        .filter(|d| !d.is_zero())
    {
        return (d, true);
    }
    let delay = if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        equal_jitter_backoff(policy, attempt)
    } else {
        policy.backoff_delay(attempt)
    };
    (delay, false)
}

/// Returns `Some(true)` if backoff completed, `Some(false)` if the deadline
/// would be exceeded, or `None` if cancelled.
async fn sleep_backoff(
    delay: Duration,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Option<bool> {
    let remaining = remaining_until(deadline)?;
    if delay >= remaining {
        return Some(false);
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        () = tokio::time::sleep(delay) => Some(true),
    }
}

pub(super) async fn send_with_retry<F>(
    op: &'static str,
    scope: AuthScope,
    policy: RetryPolicy,
    deadline: Instant,
    cancel: &CancellationToken,
    make_req: F,
) -> Result<reqwest::Response, SendError>
where
    F: Fn(Duration) -> reqwest::RequestBuilder,
{
    let max_attempts = policy.max_attempts.max(1);
    let mut attempt = 0usize;

    loop {
        if cancel.is_cancelled() {
            return Err(SendError::Cancelled);
        }
        let remaining = remaining_until(deadline)
            .ok_or_else(|| SendError::Upstream(format!("{op} exceeded overall deadline")))?;
        let attempt_timeout = remaining.min(policy.per_attempt_timeout);

        let resp = match run_cancellable_timeout(
            attempt_timeout,
            cancel,
            make_req(remaining).send(),
        )
        .await
        {
            Cancellable::Cancelled => return Err(SendError::Cancelled),
            Cancellable::TimedOut => {
                if attempt + 1 < max_attempts
                    && sleep_backoff(policy.backoff_delay(attempt), deadline, cancel)
                        .await
                        .ok_or(SendError::Cancelled)?
                {
                    attempt += 1;
                    continue;
                }
                return Err(SendError::Upstream(format!("{op} timed out")));
            }
            Cancellable::Ready(Ok(resp)) => resp,
            Cancellable::Ready(Err(e)) => {
                if attempt + 1 < max_attempts
                    && sleep_backoff(policy.backoff_delay(attempt), deadline, cancel)
                        .await
                        .ok_or(SendError::Cancelled)?
                {
                    attempt += 1;
                    continue;
                }
                return Err(SendError::Upstream(format!("{op} request failed: {e}")));
            }
        };

        let status = resp.status();
        if is_auth_failure(status, scope) {
            return Err(SendError::NeedsRelink);
        }
        if is_retryable_status(status) && attempt + 1 < max_attempts {
            let (delay, has_retry_after) =
                retry_after_or_backoff(resp.headers(), status, policy, attempt);
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                tracing::warn!(
                    op,
                    attempt = attempt + 1,
                    max_attempts,
                    delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                    has_retry_after,
                    "Amazon upstream rate limited (HTTP 429); backing off"
                );
            }
            if sleep_backoff(delay, deadline, cancel)
                .await
                .ok_or(SendError::Cancelled)?
            {
                attempt += 1;
                continue;
            }
        }
        return Ok(resp);
    }
}

pub(super) fn format_http_error(op: &str, status: reqwest::StatusCode) -> String {
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        format!("{op} rate-limited (HTTP 429) after retries; sync will resume from saved progress")
    } else {
        format!("{op} returned HTTP {}", status.as_u16())
    }
}

pub(super) async fn read_capped_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
    timeout: Duration,
    cancel: &CancellationToken,
) -> AppResult<Vec<u8>> {
    if resp
        .content_length()
        .is_some_and(|n| n > u64::try_from(max_bytes).unwrap_or(u64::MAX))
    {
        return Err(AppError::Upstream(format!(
            "Amazon response exceeded {max_bytes} bytes"
        )));
    }
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    loop {
        let rem = remaining_until(deadline)
            .ok_or_else(|| AppError::Upstream("Amazon response body timed out".to_string()))?;
        match run_cancellable_timeout(rem, cancel, resp.chunk()).await {
            Cancellable::Cancelled => return Err(AppError::Cancelled),
            Cancellable::TimedOut => {
                return Err(AppError::Upstream(
                    "Amazon response body timed out".to_string(),
                ));
            }
            Cancellable::Ready(Ok(Some(chunk))) => {
                if buf.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(AppError::Upstream(format!(
                        "Amazon response exceeded {max_bytes} bytes"
                    )));
                }
                buf.extend_from_slice(&chunk);
            }
            Cancellable::Ready(Ok(None)) => return Ok(buf),
            Cancellable::Ready(Err(e)) => {
                return Err(AppError::Upstream(format!("Amazon body read failed: {e}")));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SecretText;
    use crate::providers::amazon::api::AmazonApi;
    use crate::providers::amazon::auth::AmazonCookies;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn equal_jitter_backoff_stays_in_half_to_full_window() {
        let policy = RetryPolicy {
            max_attempts: 6,
            base_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(30),
            per_attempt_timeout: Duration::from_secs(20),
            overall_deadline: Duration::from_secs(120),
            use_jitter: true,
        };
        for _ in 0..32 {
            let d0 = equal_jitter_backoff(policy, 0);
            assert!(d0 >= Duration::from_secs(1) && d0 <= Duration::from_secs(2));
            let d4 = equal_jitter_backoff(policy, 4);
            assert!(d4 >= Duration::from_secs(15) && d4 <= Duration::from_secs(30));
        }
    }

    #[tokio::test]
    async fn search_recovers_from_http_429_and_formats_exhausted_429() {
        let server = MockServer::start().await;
        let cookies = AmazonCookies::parse(
            &SecretText::new("session-id=133-1-2; ubid-main=133-3-4; at-main=Atza|tok"),
            None,
        )
        .expect("cookies");
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            per_attempt_timeout: Duration::from_secs(5),
            overall_deadline: Duration::from_secs(15),
            use_jitter: false,
        };
        let api = AmazonApi::with_base_url(client, server.uri()).with_retry_policy(policy);
        let cancel = CancellationToken::new();

        // Two 429s followed by 200 OK -> recovers automatically.
        Mock::given(method("GET"))
            .and(path("/drive/v1/search"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
            .up_to_n_times(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/search"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"count":0,"data":[]}"#))
            .expect(1)
            .mount(&server)
            .await;

        let page = api
            .search_photos(&cookies, 0, 200, &cancel)
            .await
            .expect("recovered from 429");
        assert_eq!(page.raw_count, 0);

        // Persistent 429 exhausts retries with a clear resumable message.
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/search"))
            .respond_with(ResponseTemplate::new(429))
            .expect(3)
            .mount(&server)
            .await;

        let err = api
            .search_photos(&cookies, 0, 200, &cancel)
            .await
            .expect_err("persistent 429 should fail");
        assert!(
            err.to_string().contains("rate-limited (HTTP 429)"),
            "unexpected error: {err}"
        );
    }
}
