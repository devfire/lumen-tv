//! Amazon Photos HTTP client for account verification, photo library search,
//! and streaming image fetches.
//!
//! Resilience (`rust-resilient-services` #1-#3, #5):
//! - Connect timeout 5s, overall deadline 60s for search pages and 30s for
//!   image fetches, redirects disabled (`Policy::none()`), hard body caps
//!   (64 KiB info, 16 MiB search page, up to 64 MiB image).
//! - Single retry layer (ours): transient transport failures, per-attempt
//!   timeouts, and `429`/`502`/`503`/`504` retry with jittered exponential
//!   backoff honoring `Retry-After` inside the overall deadline. Image GETs
//!   only retry before any bytes are written to `out`.
//! - `401`/`403` and unexpected `3xx` redirects (Amazon sign-in redirect on
//!   expired cookies) map immediately to `NeedsRelink` without retrying.

use std::time::{Duration, SystemTime};

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::{AppError, AppResult};
use crate::providers::google::api::{RetryPolicy, http_client, parse_retry_after};
use crate::providers::{FetchMeta, OriginError, validate_image_content_type};

use super::auth::AmazonCookies;
use super::parse::{AmazonSearchPage, parse_search_response, validate_node_id};

const AMAZON_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const MAX_INFO_BODY: usize = 64 * 1024;
const MAX_SEARCH_BODY: usize = 16 * 1024 * 1024;
const MAX_IMAGE_BODY: u64 = 64 * 1024 * 1024;

#[derive(Clone)]
pub struct AmazonApi {
    client: reqwest::Client,
    base_url_override: Option<String>,
    retry_policy: RetryPolicy,
    search_retry_policy: RetryPolicy,
}

impl AmazonApi {
    pub fn new() -> AppResult<Self> {
        Ok(Self {
            client: http_client()?,
            base_url_override: None,
            retry_policy: RetryPolicy::default(),
            search_retry_policy: RetryPolicy::library_default(),
        })
    }

    /// Construct with a custom HTTP client and base URL (for wiremock tests).
    pub fn with_base_url(client: reqwest::Client, base_url: impl Into<String>) -> Self {
        Self {
            client,
            base_url_override: Some(base_url.into().trim_end_matches('/').to_string()),
            retry_policy: RetryPolicy::default(),
            search_retry_policy: RetryPolicy::library_default(),
        }
    }

    #[must_use = "builder returns a new AmazonApi with the configured retry policy"]
    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self.search_retry_policy = retry_policy;
        self
    }

    fn drive_base_url(&self, cookies: &AmazonCookies) -> String {
        self.base_url_override
            .clone()
            .unwrap_or_else(|| cookies.region().base_url())
    }

    fn cdproxy_base_url(&self, cookies: &AmazonCookies) -> String {
        self.base_url_override
            .clone()
            .unwrap_or_else(|| cookies.region().cdproxy_base_url().to_string())
    }

    fn get_authed(&self, url: &str, cookies: &AmazonCookies, accept: &str) -> reqwest::RequestBuilder {
        let cookie_hdr = cookies.to_cookie_header();
        self.client
            .get(url)
            .header("cookie", cookie_hdr.expose())
            .header("x-amzn-sessionid", cookies.session_id().expose())
            .header("user-agent", AMAZON_USER_AGENT)
            .header("accept", accept)
    }

    /// Verify that `cookies` authenticate against Amazon Photos
    /// (`/drive/v1/account/usage`, matching `amazon_photos` `ap.usage()`).
    pub async fn verify_account(
        &self,
        cookies: &AmazonCookies,
        cancel: &CancellationToken,
    ) -> AppResult<()> {
        let url = format!("{}/drive/v1/account/usage", self.drive_base_url(cookies));
        let timeout = self.retry_policy.per_attempt_timeout;
        let resp = match run_cancellable_timeout(
            timeout,
            cancel,
            self.get_authed(&url, cookies, "application/json")
                .timeout(timeout)
                .query(&[("resourceVersion", "V2"), ("ContentType", "JSON")])
                .send(),
        )
        .await
        {
            Cancellable::Cancelled => return Err(AppError::Cancelled),
            Cancellable::TimedOut => {
                return Err(AppError::Upstream(
                    "Amazon account verification timed out".to_string(),
                ));
            }
            Cancellable::Ready(Ok(resp)) => resp,
            Cancellable::Ready(Err(e)) => {
                return Err(AppError::Upstream(format!(
                    "Amazon account verification request failed: {e}"
                )));
            }
        };

        let status = resp.status();
        if is_auth_failure(status) {
            return Err(AppError::NeedsRelink);
        }
        if !status.is_success() {
            return Err(AppError::Upstream(format!(
                "Amazon account verification returned HTTP {}",
                status.as_u16()
            )));
        }

        // Drain bounded body to ensure the response is well-formed and capped.
        let _body = read_capped_bytes(resp, MAX_INFO_BODY, timeout, cancel).await?;
        Ok(())
    }

    /// Fetch one page of photos from `GET /drive/v1/search`.
    pub async fn search_photos(
        &self,
        cookies: &AmazonCookies,
        offset: u64,
        limit: u64,
        cancel: &CancellationToken,
    ) -> AppResult<AmazonSearchPage> {
        let url = format!("{}/drive/v1/search", self.drive_base_url(cookies));
        let policy = self.search_retry_policy;
        let max_attempts = policy.max_attempts.max(1);
        let deadline = Instant::now() + policy.overall_deadline;
        let mut attempt = 0usize;

        loop {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let remaining = remaining_until(deadline).ok_or_else(|| {
                AppError::Upstream("Amazon search exceeded overall deadline".to_string())
            })?;
            let attempt_timeout = remaining.min(policy.per_attempt_timeout);

            let resp = match run_cancellable_timeout(
                attempt_timeout,
                cancel,
                self.get_authed(&url, cookies, "application/json")
                    .timeout(remaining)
                    .query(&[
                        ("asset", "ALL"),
                        ("filters", "type:(PHOTOS)"),
                        ("tempLink", "false"),
                        ("lowResThumbnail", "false"),
                        ("resourceVersion", "V2"),
                        ("ContentType", "JSON"),
                        ("searchContext", "customer"),
                        ("sort", r#"["contentProperties.contentDate DESC"]"#),
                    ])
                    .query(&[("limit", limit), ("offset", offset)])
                    .send(),
            )
            .await
            {
                Cancellable::Cancelled => return Err(AppError::Cancelled),
                Cancellable::TimedOut => {
                    if attempt + 1 < max_attempts
                        && sleep_backoff(policy.backoff_delay(attempt), deadline, cancel)
                            .await
                            .ok_or(AppError::Cancelled)?
                    {
                        attempt += 1;
                        continue;
                    }
                    return Err(AppError::Upstream("Amazon search timed out".to_string()));
                }
                Cancellable::Ready(Ok(resp)) => resp,
                Cancellable::Ready(Err(e)) => {
                    if attempt + 1 < max_attempts
                        && sleep_backoff(policy.backoff_delay(attempt), deadline, cancel)
                            .await
                            .ok_or(AppError::Cancelled)?
                    {
                        attempt += 1;
                        continue;
                    }
                    return Err(AppError::Upstream(format!(
                        "Amazon search request failed: {e}"
                    )));
                }
            };

            let status = resp.status();
            if is_auth_failure(status) {
                return Err(AppError::NeedsRelink);
            }
            if is_retryable_status(status) && attempt + 1 < max_attempts {
                let delay = retry_after_or_backoff(resp.headers(), policy, attempt);
                if sleep_backoff(delay, deadline, cancel)
                    .await
                    .ok_or(AppError::Cancelled)?
                {
                    attempt += 1;
                    continue;
                }
            }
            if !status.is_success() {
                return Err(AppError::Upstream(format!(
                    "Amazon search returned HTTP {}",
                    status.as_u16()
                )));
            }

            let body_remaining = remaining_until(deadline).ok_or_else(|| {
                AppError::Upstream("Amazon search exceeded overall deadline".to_string())
            })?;
            let bytes = read_capped_bytes(resp, MAX_SEARCH_BODY, body_remaining, cancel).await?;
            return parse_search_response(&bytes);
        }
    }

    /// Stream an image from `GET /drive/v1/nodes/{node_id}/content?viewBox={w},{h}`
    /// into `out` with content-type validation and a hard byte cap.
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch_image_to(
        &self,
        cookies: &AmazonCookies,
        node_id: &str,
        width: u64,
        height: u64,
        max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
        cancel: &CancellationToken,
    ) -> Result<FetchMeta, OriginError> {
        if !validate_node_id(node_id) {
            return Err(OriginError::Upstream(
                "invalid Amazon node_id for image fetch".to_string(),
            ));
        }
        let url = format!(
            "{}/nodes/{node_id}/content?viewBox={width},{height}",
            self.cdproxy_base_url(cookies)
        );
        let cap = max_bytes.min(MAX_IMAGE_BODY);
        let policy = self.retry_policy;
        let max_attempts = policy.max_attempts.max(1);
        let deadline = Instant::now() + policy.overall_deadline;
        let mut attempt = 0usize;

        loop {
            if cancel.is_cancelled() {
                return Err(OriginError::Cancelled);
            }
            let remaining = remaining_until(deadline).ok_or_else(|| {
                OriginError::Upstream("Amazon image fetch exceeded overall deadline".to_string())
            })?;
            let attempt_timeout = remaining.min(policy.per_attempt_timeout);

            let mut resp = match run_cancellable_timeout(
                attempt_timeout,
                cancel,
                self.get_authed(&url, cookies, "image/*")
                    .timeout(remaining)
                    .send(),
            )
            .await
            {
                Cancellable::Cancelled => return Err(OriginError::Cancelled),
                Cancellable::TimedOut => {
                    if attempt + 1 < max_attempts
                        && sleep_backoff(policy.backoff_delay(attempt), deadline, cancel)
                            .await
                            .ok_or(OriginError::Cancelled)?
                    {
                        attempt += 1;
                        continue;
                    }
                    return Err(OriginError::Upstream(
                        "Amazon image fetch timed out".to_string(),
                    ));
                }
                Cancellable::Ready(Ok(resp)) => resp,
                Cancellable::Ready(Err(e)) => {
                    if attempt + 1 < max_attempts
                        && sleep_backoff(policy.backoff_delay(attempt), deadline, cancel)
                            .await
                            .ok_or(OriginError::Cancelled)?
                    {
                        attempt += 1;
                        continue;
                    }
                    return Err(OriginError::Upstream(format!(
                        "Amazon image fetch request failed: {e}"
                    )));
                }
            };

            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                return Err(OriginError::NotFound);
            }
            if is_auth_failure(status) {
                return Err(OriginError::NeedsRelink);
            }
            if is_retryable_status(status) && attempt + 1 < max_attempts {
                let delay = retry_after_or_backoff(resp.headers(), policy, attempt);
                if sleep_backoff(delay, deadline, cancel)
                    .await
                    .ok_or(OriginError::Cancelled)?
                {
                    attempt += 1;
                    continue;
                }
            }
            if !status.is_success() {
                return Err(OriginError::Upstream(format!(
                    "Amazon image fetch returned HTTP {}",
                    status.as_u16()
                )));
            }

            let raw_ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok());
            let content_type = validate_image_content_type(raw_ct)?;

            if let Some(declared) = resp.content_length()
                && declared > cap
            {
                return Err(OriginError::TooLarge { max_bytes: cap });
            }

            let mut total: u64 = 0;
            loop {
                let chunk_remaining = remaining_until(deadline).ok_or_else(|| {
                    OriginError::Upstream(
                        "Amazon image stream exceeded overall deadline".to_string(),
                    )
                })?;
                match run_cancellable_timeout(chunk_remaining, cancel, resp.chunk()).await {
                    Cancellable::Cancelled => return Err(OriginError::Cancelled),
                    Cancellable::TimedOut => {
                        return Err(OriginError::Upstream(
                            "Amazon image stream timed out".to_string(),
                        ));
                    }
                    Cancellable::Ready(Ok(Some(chunk))) => {
                        let next = total
                            .checked_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX))
                            .ok_or(OriginError::TooLarge { max_bytes: cap })?;
                        if next > cap {
                            return Err(OriginError::TooLarge { max_bytes: cap });
                        }
                        out.write_all(&chunk).await.map_err(|e| {
                            OriginError::Upstream(format!("failed writing image bytes: {e}"))
                        })?;
                        total = next;
                    }
                    Cancellable::Ready(Ok(None)) => break,
                    Cancellable::Ready(Err(e)) => {
                        return Err(OriginError::Upstream(format!(
                            "Amazon image stream failed: {e}"
                        )));
                    }
                }
            }
            out.flush()
                .await
                .map_err(|e| OriginError::Upstream(format!("failed flushing image bytes: {e}")))?;

            return Ok(FetchMeta {
                content_type,
                bytes: total,
            });
        }
    }
}

enum Cancellable<T> {
    Ready(T),
    TimedOut,
    Cancelled,
}

async fn run_cancellable_timeout<F, T>(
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

fn remaining_until(deadline: Instant) -> Option<Duration> {
    let now = Instant::now();
    (deadline > now).then(|| deadline.saturating_duration_since(now))
}

fn is_auth_failure(status: reqwest::StatusCode) -> bool {
    matches!(status, reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN)
        || status.is_redirection()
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

fn retry_after_or_backoff(
    headers: &reqwest::header::HeaderMap,
    policy: RetryPolicy,
    attempt: usize,
) -> Duration {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_retry_after(v, SystemTime::now()))
        .unwrap_or_else(|| policy.backoff_delay(attempt))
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

async fn read_capped_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
    timeout: Duration,
    cancel: &CancellationToken,
) -> AppResult<Vec<u8>> {
    if resp.content_length().is_some_and(|n| n > u64::try_from(max_bytes).unwrap_or(u64::MAX)) {
        return Err(AppError::Upstream(format!("Amazon response exceeded {max_bytes} bytes")));
    }
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    loop {
        let rem = remaining_until(deadline)
            .ok_or_else(|| AppError::Upstream("Amazon response body timed out".to_string()))?;
        match run_cancellable_timeout(rem, cancel, resp.chunk()).await {
            Cancellable::Cancelled => return Err(AppError::Cancelled),
            Cancellable::TimedOut => return Err(AppError::Upstream("Amazon response body timed out".to_string())),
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
