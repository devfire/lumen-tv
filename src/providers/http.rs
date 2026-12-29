//! The one HTTP retry layer shared by every provider client: retry policy and
//! backoff, the attempt and deadline budget, cancellation, capped body reads
//! and image streaming. Provider clients add only URLs, headers, auth and
//! status rules (see [`Exchange`]).

use std::future::Future;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use reqwest::StatusCode;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::{AppError, AppResult};
use crate::providers::{FetchMeta, OriginError, validate_image_content_type};

#[cfg(test)]
mod tests;

/// Settings shared by every upstream client: redirects are never followed (a
/// redirect is a signal the caller inspects) and connecting is bounded.
pub(crate) fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
}

pub(crate) fn build_client(builder: reqwest::ClientBuilder) -> AppResult<reqwest::Client> {
    builder
        .build()
        .map_err(|e| AppError::Internal(format!("failed to build HTTP client: {e}")))
}

/// Build the HTTP client for library and image calls.
pub fn api_client() -> AppResult<reqwest::Client> {
    build_client(client_builder().timeout(Duration::from_secs(60)).gzip(true))
}

/// How backoff delays are randomised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Jitter {
    /// Exact exponential delays, for deterministic tests.
    Disabled,
    /// `rand(0..=delay)`.
    Full,
    /// [`Jitter::Full`], except after HTTP 429: `delay/2 + rand(0..=delay/2)`,
    /// so a rate-limited retry never rolls a near-zero wait and re-triggers
    /// the limiter.
    EqualOnRateLimit,
}

/// Retry/deadline policy for idempotent upstream requests.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub max_attempts: usize,
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub per_attempt_timeout: Duration,
    pub overall_deadline: Duration,
    pub jitter: Jitter,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(4),
            per_attempt_timeout: Duration::from_secs(9),
            overall_deadline: Duration::from_secs(30),
            jitter: Jitter::Full,
        }
    }
}

impl RetryPolicy {
    /// Exponential backoff for 0-based `attempt`, following a response with
    /// `status` (`None` when no response arrived).
    fn backoff_delay(&self, attempt: usize, status: Option<StatusCode>) -> Duration {
        let shift = u32::try_from(attempt.min(16)).unwrap_or(16);
        let capped = self
            .base_delay
            .saturating_mul(1u32.checked_shl(shift).unwrap_or(u32::MAX))
            .min(self.max_delay);
        match self.jitter {
            Jitter::Disabled => capped,
            Jitter::EqualOnRateLimit if status == Some(StatusCode::TOO_MANY_REQUESTS) => {
                let half = capped / 2;
                half.saturating_add(random_up_to(half))
            }
            Jitter::Full | Jitter::EqualOnRateLimit => random_up_to(capped),
        }
    }
}

/// Uniform millisecond delay in `0..=max`; the midpoint if the OS has no
/// randomness to give.
fn random_up_to(max: Duration) -> Duration {
    let max_ms = u64::try_from(max.as_millis()).unwrap_or(u64::MAX);
    if max_ms == 0 {
        return Duration::ZERO;
    }
    let mut raw = [0u8; 8];
    Duration::from_millis(match getrandom::fill(&mut raw) {
        Ok(()) => u64::from_le_bytes(raw) % max_ms.saturating_add(1),
        Err(_) => max_ms / 2,
    })
}

/// Parse an HTTP `Retry-After` header (delta-seconds or HTTP-date).
fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let trimmed = value.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let target = httpdate::parse_http_date(trimmed).ok()?;
    Some(target.duration_since(now).unwrap_or(Duration::ZERO))
}

/// The upstream's requested wait. A zero or past value asks for nothing, so
/// the computed backoff applies instead.
fn retry_after(resp: &reqwest::Response) -> Option<Duration> {
    resp.headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_retry_after(v, SystemTime::now()))
        .filter(|d| !d.is_zero())
}

fn is_retryable_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 429 | 502 | 503 | 504)
}

/// Why an upstream call produced no usable response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HttpError {
    Cancelled,
    NeedsRelink,
    Upstream(String),
}

impl From<HttpError> for AppError {
    fn from(err: HttpError) -> Self {
        match err {
            HttpError::Cancelled => Self::Cancelled,
            HttpError::NeedsRelink => Self::NeedsRelink,
            HttpError::Upstream(msg) => Self::Upstream(msg),
        }
    }
}

impl From<HttpError> for OriginError {
    fn from(err: HttpError) -> Self {
        match err {
            HttpError::Cancelled => Self::Cancelled,
            HttpError::NeedsRelink => Self::NeedsRelink,
            HttpError::Upstream(msg) => Self::Upstream(msg),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Interrupted {
    Cancelled,
    TimedOut,
}

/// Run `fut` for at most `timeout`, giving up at once if `cancel` is signalled.
pub(crate) async fn run_cancellable<F: Future>(
    timeout: Duration,
    cancel: &CancellationToken,
    fut: F,
) -> Result<F::Output, Interrupted> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(Interrupted::Cancelled),
        res = tokio::time::timeout(timeout, fut) => res.map_err(|_| Interrupted::TimedOut),
    }
}

/// What the caller does with a response before the shared retry rules apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Send again at once without spending an attempt (refreshed credential).
    Resend,
    /// Retry a retryable status, hand any other to the caller.
    Proceed,
}

/// The provider-specific half of [`Call::send`].
pub(crate) trait Exchange {
    /// Build the next attempt's request, taking at most `timeout` to do so.
    fn request(
        &mut self,
        timeout: Duration,
    ) -> impl Future<Output = Result<reqwest::RequestBuilder, HttpError>> + Send;

    /// Classify a response status; `Err` ends the call.
    fn classify(&mut self, status: StatusCode) -> Result<Verdict, HttpError>;
}

/// The final response of [`Call::send`], for the caller to map to its own
/// semantics.
pub(crate) struct Sent {
    pub(crate) resp: reqwest::Response,
    /// A retry was due, but its wait would have passed the deadline.
    pub(crate) deadline_exceeded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Backoff {
    Slept,
    AttemptsExhausted,
    DeadlineExceeded,
}

/// Why a response body could not be read in full.
#[derive(Debug)]
pub(crate) enum ReadError {
    TooLarge,
    TimedOut,
    Cancelled,
    Transport(reqwest::Error),
}

impl ReadError {
    /// Worth another attempt at the whole request.
    pub(crate) fn is_transient(&self) -> bool {
        matches!(self, Self::TimedOut | Self::Transport(_))
    }
}

/// One logical upstream call: its attempts, overall deadline and cancellation.
pub(crate) struct Call<'a> {
    /// Prefixes error messages, e.g. `"thumbnail request"`.
    label: &'static str,
    policy: RetryPolicy,
    deadline: Instant,
    retries: usize,
    cancel: &'a CancellationToken,
}

impl<'a> Call<'a> {
    pub(crate) fn new(
        label: &'static str,
        policy: RetryPolicy,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> Self {
        Self {
            label,
            policy,
            deadline,
            retries: 0,
            cancel,
        }
    }

    fn upstream(&self, what: impl std::fmt::Display) -> HttpError {
        HttpError::Upstream(format!("{} {what}", self.label))
    }

    fn remaining(&self) -> Result<Duration, HttpError> {
        if self.cancel.is_cancelled() {
            return Err(HttpError::Cancelled);
        }
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(self.upstream("exceeded overall deadline"));
        }
        Ok(remaining)
    }

    /// Spend one retry: sleep for `delay` if an attempt is left and the sleep
    /// ends before the deadline.
    pub(crate) async fn back_off(&mut self, delay: Duration) -> Result<Backoff, HttpError> {
        if self.retries.saturating_add(1) >= self.policy.max_attempts {
            return Ok(Backoff::AttemptsExhausted);
        }
        if delay >= self.deadline.saturating_duration_since(Instant::now()) {
            return Ok(Backoff::DeadlineExceeded);
        }
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Err(HttpError::Cancelled),
            () = tokio::time::sleep(delay) => {}
        }
        self.retries = self.retries.saturating_add(1);
        Ok(Backoff::Slept)
    }

    /// Back off after a failure that carried no status; `true` to try again.
    pub(crate) async fn retry(&mut self) -> Result<bool, HttpError> {
        let delay = self.policy.backoff_delay(self.retries, None);
        Ok(self.back_off(delay).await? == Backoff::Slept)
    }

    /// Send until there is a response to hand back: transport failures,
    /// per-attempt timeouts and `429`/`502`/`503`/`504` are retried with
    /// backoff or `Retry-After`, within the attempt and deadline budget.
    pub(crate) async fn send(&mut self, exchange: &mut impl Exchange) -> Result<Sent, HttpError> {
        loop {
            let timeout = self.remaining()?.min(self.policy.per_attempt_timeout);
            let request = exchange.request(timeout).await?;
            let remaining = self.remaining()?;
            let sent = run_cancellable(
                remaining.min(self.policy.per_attempt_timeout),
                self.cancel,
                request.timeout(remaining).send(),
            )
            .await;
            let resp = match sent {
                Ok(Ok(resp)) => resp,
                Ok(Err(e)) => {
                    if self.retry().await? {
                        continue;
                    }
                    return Err(self.upstream(format_args!("failed: {e}")));
                }
                Err(Interrupted::TimedOut) => {
                    if self.retry().await? {
                        continue;
                    }
                    return Err(self.upstream("timed out"));
                }
                Err(Interrupted::Cancelled) => return Err(HttpError::Cancelled),
            };
            let status = resp.status();
            if exchange.classify(status)? == Verdict::Resend {
                continue;
            }
            let mut deadline_exceeded = false;
            if is_retryable_status(status) {
                let requested = retry_after(&resp);
                let delay = requested
                    .unwrap_or_else(|| self.policy.backoff_delay(self.retries, Some(status)));
                if status == StatusCode::TOO_MANY_REQUESTS {
                    tracing::warn!(
                        call = self.label,
                        attempt = self.retries.saturating_add(1),
                        max_attempts = self.policy.max_attempts,
                        delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        has_retry_after = requested.is_some(),
                        "upstream rate limited (HTTP 429)"
                    );
                }
                match self.back_off(delay).await? {
                    Backoff::Slept => continue,
                    Backoff::DeadlineExceeded => deadline_exceeded = true,
                    Backoff::AttemptsExhausted => {}
                }
            }
            return Ok(Sent {
                resp,
                deadline_exceeded,
            });
        }
    }

    /// Next body chunk, bounded by the deadline and by the per-attempt timeout
    /// as an idle limit.
    async fn next_chunk(&self, resp: &mut reqwest::Response) -> Result<Option<Bytes>, ReadError> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ReadError::TimedOut);
        }
        let timeout = remaining.min(self.policy.per_attempt_timeout);
        match run_cancellable(timeout, self.cancel, resp.chunk()).await {
            Ok(chunk) => chunk.map_err(ReadError::Transport),
            Err(Interrupted::TimedOut) => Err(ReadError::TimedOut),
            Err(Interrupted::Cancelled) => Err(ReadError::Cancelled),
        }
    }

    /// Read a whole body of at most `max` bytes, counted as chunks arrive so a
    /// missing or false `Content-Length` cannot bypass the cap.
    pub(crate) async fn read_capped(
        &self,
        mut resp: reqwest::Response,
        max: usize,
    ) -> Result<Vec<u8>, ReadError> {
        if resp
            .content_length()
            .is_some_and(|n| n > u64::try_from(max).unwrap_or(u64::MAX))
        {
            return Err(ReadError::TooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = self.next_chunk(&mut resp).await? {
            if body.len().saturating_add(chunk.len()) > max {
                return Err(ReadError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// [`Call::read_capped`] for a body that is not worth a retry.
    pub(crate) async fn read_body(
        &self,
        resp: reqwest::Response,
        max: usize,
    ) -> Result<Vec<u8>, HttpError> {
        self.read_capped(resp, max)
            .await
            .map_err(|e| self.read_error(e, max))
    }

    /// Describe a [`Call::read_capped`] failure.
    pub(crate) fn read_error(&self, err: ReadError, max: usize) -> HttpError {
        match err {
            ReadError::Cancelled => HttpError::Cancelled,
            ReadError::TooLarge => {
                self.upstream(format_args!("response exceeded the {max}-byte cap"))
            }
            ReadError::TimedOut => self.upstream("response body timed out"),
            ReadError::Transport(e) => self.upstream(format_args!("response read failed: {e}")),
        }
    }

    /// Stream a successful image response into `out`: `image/*` only, at most
    /// `max_bytes`, never empty.
    pub(crate) async fn stream_image(
        &self,
        mut resp: reqwest::Response,
        max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<FetchMeta, OriginError> {
        let content_type = validate_image_content_type(
            resp.headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
        )?;
        if resp.content_length().is_some_and(|n| n > max_bytes) {
            return Err(OriginError::TooLarge { max_bytes });
        }
        let mut total: u64 = 0;
        loop {
            let chunk = match self.next_chunk(&mut resp).await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(ReadError::Cancelled) => return Err(OriginError::Cancelled),
                Err(ReadError::TooLarge) => return Err(OriginError::TooLarge { max_bytes }),
                Err(ReadError::TimedOut) => {
                    return Err(self.upstream("stream timed out before completing").into());
                }
                Err(ReadError::Transport(e)) => {
                    return Err(self.upstream(format_args!("stream failed: {e}")).into());
                }
            };
            total = total.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            if total > max_bytes {
                return Err(OriginError::TooLarge { max_bytes });
            }
            out.write_all(&chunk)
                .await
                .map_err(|e| self.upstream(format_args!("failed writing image bytes: {e}")))?;
        }
        if total == 0 {
            return Err(self.upstream("response body was empty").into());
        }
        out.flush()
            .await
            .map_err(|e| self.upstream(format_args!("failed flushing image bytes: {e}")))?;
        Ok(FetchMeta {
            content_type,
            bytes: total,
        })
    }
}
