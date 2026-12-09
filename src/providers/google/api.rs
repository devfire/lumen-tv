//! Google Photos library RPCs (`get_library_state`, `get_library_page_init`,
//! `get_library_page`) and the thumbnail/image fetch, over the generic wire
//! codec with committed request templates.
//!
//! Resilience (PLAN.md + `rust-resilient-services`):
//! - Connect 5s, overall 60s (18s per attempt) for library pages (large
//!   payloads) and overall 30s (9s per attempt) for image fetches; no
//!   redirects; hard response byte caps (32 MiB library, configurable up to
//!   64 MiB image).
//! - Exactly one retry layer (reqwest-level retries are off): idempotent
//!   library RPCs and image GETs retry transient transport failures,
//!   per-attempt timeouts, and `429`/`502`/`503`/`504` with full-jittered
//!   exponential backoff and `Retry-After` support, bounded by the overall
//!   deadline (and for image GETs, only before any body bytes have been
//!   written to the caller's stream).
//! - On HTTP 401 the bearer is refreshed once (single-flight across concurrent
//!   401s) and the call retried once without re-minting on subsequent retries;
//!   `BadAuthentication`/`NeedsBrowser` maps to `OriginError::NeedsRelink`.

use std::time::{Duration, SystemTime};

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::crypto::SecretText;
use crate::error::{AppError, AppResult};
use crate::providers::{FetchMeta, OriginError, validate_image_content_type};

use super::auth::{AccountAuth, AuthError};
use super::parse::{LibraryPage, parse_library_page};
use super::wire::patch_token;

const LIBRARY_ENDPOINT: &str =
    "https://photosdata-pa.googleapis.com/6439526531001121323/18047484249733410717";
const THUMBNAIL_BASE: &str = "https://ap2.googleusercontent.com/gpa";
const PHOTOS_USER_AGENT: &str = "com.google.android.apps.photos/49029607 (Linux; U; Android 9; en_US; Pixel XL; Build/PQ2A.190205.001; Cronet/127.0.6510.5) (gzip)";

const MAX_LIBRARY_BODY: usize = 32 * 1024 * 1024;
const MAX_IMAGE_BODY: u64 = 64 * 1024 * 1024;
const MAX_MEDIA_KEY_LEN: usize = 512;

/// Cap on bytes read from a failed response body for diagnostics.
const MAX_ERROR_BODY: usize = 16 * 1024;
/// Maximum characters of an untrusted error body kept in an error message.
const ERROR_EXCERPT_CHARS: usize = 200;

const STATE_TEMPLATE: &[u8] = include_bytes!("../../../tests/fixtures/get_library_state.bin");
const PAGE_INIT_TEMPLATE: &[u8] =
    include_bytes!("../../../tests/fixtures/get_library_page_init.bin");
const PAGE_TEMPLATE: &[u8] = include_bytes!("../../../tests/fixtures/get_library_page.bin");

#[derive(Debug, Clone)]
pub struct ApiEndpoints {
    pub library: String,
    pub thumbnail_base: String,
}

impl Default for ApiEndpoints {
    fn default() -> Self {
        Self {
            library: LIBRARY_ENDPOINT.to_string(),
            thumbnail_base: THUMBNAIL_BASE.to_string(),
        }
    }
}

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
    fn backoff_delay(&self, attempt: usize) -> Duration {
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

fn is_retryable_status(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 429 | 502 | 503 | 504)
}

fn map_auth_error(err: AuthError) -> OriginError {
    if err.is_relink() {
        OriginError::NeedsRelink
    } else {
        OriginError::Upstream(err.to_string())
    }
}

/// Build the HTTP client for library/image calls.
pub fn http_client() -> AppResult<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| AppError::Internal(format!("failed to build HTTP client: {e}")))
}

#[derive(Clone)]
pub struct GoogleApi {
    client: reqwest::Client,
    endpoints: ApiEndpoints,
    retry_policy: RetryPolicy,
    library_retry_policy: RetryPolicy,
}

impl GoogleApi {
    pub fn new() -> AppResult<Self> {
        Ok(Self {
            client: http_client()?,
            endpoints: ApiEndpoints::default(),
            retry_policy: RetryPolicy::default(),
            library_retry_policy: RetryPolicy::library_default(),
        })
    }

    pub fn with_parts(client: reqwest::Client, endpoints: ApiEndpoints) -> Self {
        Self {
            client,
            endpoints,
            retry_policy: RetryPolicy::default(),
            library_retry_policy: RetryPolicy::library_default(),
        }
    }

    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self.library_retry_policy = retry_policy;
        self
    }

    pub fn with_library_retry_policy(mut self, library_retry_policy: RetryPolicy) -> Self {
        self.library_retry_policy = library_retry_policy;
        self
    }

    /// First call of a sync run (init or delta): carries the sync token
    /// (empty when uninitialized).
    pub async fn library_state(
        &self,
        auth: &AccountAuth,
        sync_token: &str,
        cancel: &CancellationToken,
    ) -> AppResult<LibraryPage> {
        let body = patch_token(STATE_TEMPLATE, 6, sync_token)?;
        self.post_library(auth, body, !sync_token.is_empty(), cancel)
            .await
    }

    /// Init paging: resume token only.
    pub async fn library_page_init(
        &self,
        auth: &AccountAuth,
        resume_token: &str,
        cancel: &CancellationToken,
    ) -> AppResult<LibraryPage> {
        let body = patch_token(PAGE_INIT_TEMPLATE, 4, resume_token)?;
        self.post_library(auth, body, !resume_token.is_empty(), cancel)
            .await
    }

    /// Delta paging within one cycle: resume + the cycle's sync token.
    pub async fn library_page(
        &self,
        auth: &AccountAuth,
        resume_token: &str,
        sync_token: &str,
        cancel: &CancellationToken,
    ) -> AppResult<LibraryPage> {
        let body = patch_token(PAGE_TEMPLATE, 4, resume_token)?;
        let body = patch_token(&body, 6, sync_token)?;
        let has_token = !resume_token.is_empty() || !sync_token.is_empty();
        self.post_library(auth, body, has_token, cancel).await
    }

    async fn post_library(
        &self,
        auth: &AccountAuth,
        body: Vec<u8>,
        has_token: bool,
        cancel: &CancellationToken,
    ) -> AppResult<LibraryPage> {
        let policy = self.library_retry_policy;
        let max_attempts = policy.max_attempts.max(1);
        let deadline = Instant::now() + policy.overall_deadline;
        let mut has_refreshed = false;
        let mut refresh_from: Option<SecretText> = None;
        let mut attempt = 0usize;

        loop {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let remaining = remaining_until(deadline).ok_or_else(|| {
                AppError::Upstream("library RPC exceeded overall deadline".to_string())
            })?;
            let auth_timeout = remaining.min(policy.per_attempt_timeout);

            let bearer = if let Some(failed) = refresh_from.take() {
                match run_cancellable_timeout(auth_timeout, cancel, auth.refresh(&failed)).await {
                    CancellableTimeout::Ready(res) => res.map_err(AppError::from)?,
                    CancellableTimeout::TimedOut => {
                        return Err(AppError::Upstream("bearer refresh timed out".to_string()));
                    }
                    CancellableTimeout::Cancelled => return Err(AppError::Cancelled),
                }
            } else {
                match run_cancellable_timeout(auth_timeout, cancel, auth.bearer()).await {
                    CancellableTimeout::Ready(res) => res.map_err(AppError::from)?,
                    CancellableTimeout::TimedOut => {
                        return Err(AppError::Upstream("bearer mint timed out".to_string()));
                    }
                    CancellableTimeout::Cancelled => return Err(AppError::Cancelled),
                }
            };

            let remaining = remaining_until(deadline).ok_or_else(|| {
                AppError::Upstream("library RPC exceeded overall deadline".to_string())
            })?;
            let attempt_timeout = remaining.min(policy.per_attempt_timeout);

            let send_res = run_cancellable_timeout(
                attempt_timeout,
                cancel,
                self.client
                    .post(&self.endpoints.library)
                    .timeout(remaining)
                    .header("accept-encoding", "gzip")
                    .header("Accept-Language", "en_US")
                    .header("content-type", "application/x-protobuf")
                    .header("User-Agent", PHOTOS_USER_AGENT)
                    .header("Authorization", format!("Bearer {}", bearer.expose()))
                    .header("x-goog-ext-173412678-bin", "CgcIAhClARgC")
                    .header("x-goog-ext-174067345-bin", "CgIIAg==")
                    .body(body.clone())
                    .send(),
            )
            .await;

            let resp = match send_res {
                CancellableTimeout::Cancelled => return Err(AppError::Cancelled),
                CancellableTimeout::Ready(Ok(resp)) => resp,
                CancellableTimeout::Ready(Err(e)) => {
                    if attempt + 1 < max_attempts {
                        let delay = policy.backoff_delay(attempt);
                        match sleep_within_deadline(delay, deadline, cancel).await {
                            BackoffOutcome::Slept => {
                                attempt += 1;
                                continue;
                            }
                            BackoffOutcome::Cancelled => return Err(AppError::Cancelled),
                            BackoffOutcome::DeadlineExceeded => {
                                return Err(AppError::Upstream(format!(
                                    "library request failed before deadline: {e}"
                                )));
                            }
                        }
                    }
                    return Err(AppError::Upstream(format!("library request failed: {e}")));
                }
                CancellableTimeout::TimedOut => {
                    if attempt + 1 < max_attempts {
                        let delay = policy.backoff_delay(attempt);
                        match sleep_within_deadline(delay, deadline, cancel).await {
                            BackoffOutcome::Slept => {
                                attempt += 1;
                                continue;
                            }
                            BackoffOutcome::Cancelled => return Err(AppError::Cancelled),
                            BackoffOutcome::DeadlineExceeded => {
                                return Err(AppError::Upstream(
                                    "library request exceeded overall deadline".to_string(),
                                ));
                            }
                        }
                    }
                    return Err(AppError::Upstream("library request timed out".to_string()));
                }
            };

            let status = resp.status();
            if status.as_u16() == 401 && !has_refreshed {
                has_refreshed = true;
                refresh_from = Some(bearer);
                continue;
            }
            if is_retryable_status(status) && attempt + 1 < max_attempts {
                let retry_after = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| parse_retry_after(v, SystemTime::now()));
                let delay = retry_after.unwrap_or_else(|| policy.backoff_delay(attempt));
                match sleep_within_deadline(delay, deadline, cancel).await {
                    BackoffOutcome::Slept => {
                        attempt += 1;
                        continue;
                    }
                    BackoffOutcome::Cancelled => return Err(AppError::Cancelled),
                    BackoffOutcome::DeadlineExceeded => {
                        return Err(AppError::Upstream(format!(
                            "library RPC returned HTTP {status} (Retry-After exceeds deadline)"
                        )));
                    }
                }
            }

            if !status.is_success() {
                if status.as_u16() == 401 && has_refreshed {
                    return Err(AppError::Upstream(
                        "library RPC still unauthorized after bearer refresh".to_string(),
                    ));
                }
                let detail = match read_capped(
                    resp,
                    MAX_LIBRARY_BODY,
                    deadline,
                    policy.per_attempt_timeout,
                    cancel,
                )
                .await
                {
                    Ok(bytes) => format!("{} bytes", bytes.len()),
                    Err(ReadCappedError::TooLarge) => {
                        return Err(AppError::Upstream(format!(
                            "response exceeded the {MAX_LIBRARY_BODY}-byte cap"
                        )));
                    }
                    Err(ReadCappedError::Cancelled) => return Err(AppError::Cancelled),
                    Err(ReadCappedError::Timeout | ReadCappedError::Transport(_)) => {
                        "unreadable body".to_string()
                    }
                };
                let msg = format!(
                    "library RPC returned HTTP {status} ({detail}); token may be stale/revoked or RPC shape changed"
                );
                if has_token && matches!(status.as_u16(), 400 | 410 | 412) {
                    return Err(AppError::SyncTokenRejected(msg));
                }
                return Err(AppError::Upstream(msg));
            }

            let bytes = match read_capped(
                resp,
                MAX_LIBRARY_BODY,
                deadline,
                policy.per_attempt_timeout,
                cancel,
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(ReadCappedError::TooLarge) => {
                    return Err(AppError::Upstream(format!(
                        "response exceeded the {MAX_LIBRARY_BODY}-byte cap"
                    )));
                }
                Err(ReadCappedError::Cancelled) => return Err(AppError::Cancelled),
                Err(ReadCappedError::Timeout) => {
                    if attempt + 1 < max_attempts {
                        let delay = policy.backoff_delay(attempt);
                        match sleep_within_deadline(delay, deadline, cancel).await {
                            BackoffOutcome::Slept => {
                                attempt += 1;
                                continue;
                            }
                            BackoffOutcome::Cancelled => return Err(AppError::Cancelled),
                            BackoffOutcome::DeadlineExceeded => {
                                return Err(AppError::Upstream(
                                    "library response body exceeded overall deadline".to_string(),
                                ));
                            }
                        }
                    }
                    return Err(AppError::Upstream(
                        "library response body timed out".to_string(),
                    ));
                }
                Err(ReadCappedError::Transport(e)) => {
                    if attempt + 1 < max_attempts {
                        let delay = policy.backoff_delay(attempt);
                        match sleep_within_deadline(delay, deadline, cancel).await {
                            BackoffOutcome::Slept => {
                                attempt += 1;
                                continue;
                            }
                            BackoffOutcome::Cancelled => return Err(AppError::Cancelled),
                            BackoffOutcome::DeadlineExceeded => {
                                return Err(AppError::Upstream(format!(
                                    "library response read failed before deadline: {e}"
                                )));
                            }
                        }
                    }
                    return Err(AppError::Upstream(format!(
                        "library response read failed: {e}"
                    )));
                }
            };
            return parse_library_page(&bytes).map_err(AppError::from);
        }
    }

    /// Stream thumbnail/image bytes directly to `out` with an overall deadline,
    /// per-attempt timeout, bounded retries on transient failures (before any
    /// bytes are written), `image/*` content-type validation, and a hard byte cap.
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch_thumbnail_to(
        &self,
        auth: &AccountAuth,
        media_key: &str,
        width: u64,
        height: u64,
        content_version: u64,
        max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
        cancel: &CancellationToken,
    ) -> Result<FetchMeta, OriginError> {
        let url = thumbnail_url(
            &self.endpoints.thumbnail_base,
            media_key,
            width,
            height,
            content_version,
        )?;
        let policy = self.retry_policy;
        let max_attempts = policy.max_attempts.max(1);
        let deadline = Instant::now() + policy.overall_deadline;
        let mut has_refreshed = false;
        let mut refresh_from: Option<SecretText> = None;
        let mut attempt = 0usize;

        loop {
            if cancel.is_cancelled() {
                return Err(OriginError::Cancelled);
            }
            let remaining = remaining_until(deadline).ok_or_else(|| {
                OriginError::Upstream("thumbnail fetch exceeded overall deadline".to_string())
            })?;
            let auth_timeout = remaining.min(policy.per_attempt_timeout);

            let bearer = if let Some(failed) = refresh_from.take() {
                match run_cancellable_timeout(auth_timeout, cancel, auth.refresh(&failed)).await {
                    CancellableTimeout::Ready(res) => res.map_err(map_auth_error)?,
                    CancellableTimeout::TimedOut => {
                        return Err(OriginError::Upstream(
                            "bearer refresh timed out".to_string(),
                        ));
                    }
                    CancellableTimeout::Cancelled => return Err(OriginError::Cancelled),
                }
            } else {
                match run_cancellable_timeout(auth_timeout, cancel, auth.bearer()).await {
                    CancellableTimeout::Ready(res) => res.map_err(map_auth_error)?,
                    CancellableTimeout::TimedOut => {
                        return Err(OriginError::Upstream("bearer mint timed out".to_string()));
                    }
                    CancellableTimeout::Cancelled => return Err(OriginError::Cancelled),
                }
            };

            let remaining = remaining_until(deadline).ok_or_else(|| {
                OriginError::Upstream("thumbnail fetch exceeded overall deadline".to_string())
            })?;
            let attempt_timeout = remaining.min(policy.per_attempt_timeout);

            let send_res = run_cancellable_timeout(
                attempt_timeout,
                cancel,
                self.client
                    .get(&url)
                    .timeout(remaining)
                    .header("authorization", format!("Bearer {}", bearer.expose()))
                    .header("user-agent", PHOTOS_USER_AGENT)
                    .send(),
            )
            .await;

            let mut resp = match send_res {
                CancellableTimeout::Cancelled => return Err(OriginError::Cancelled),
                CancellableTimeout::Ready(Ok(resp)) => resp,
                CancellableTimeout::Ready(Err(e)) => {
                    if attempt + 1 < max_attempts {
                        let delay = policy.backoff_delay(attempt);
                        match sleep_within_deadline(delay, deadline, cancel).await {
                            BackoffOutcome::Slept => {
                                attempt += 1;
                                continue;
                            }
                            BackoffOutcome::Cancelled => return Err(OriginError::Cancelled),
                            BackoffOutcome::DeadlineExceeded => {
                                return Err(OriginError::Upstream(format!(
                                    "thumbnail request failed before deadline: {e}"
                                )));
                            }
                        }
                    }
                    return Err(OriginError::Upstream(format!(
                        "thumbnail request failed: {e}"
                    )));
                }
                CancellableTimeout::TimedOut => {
                    if attempt + 1 < max_attempts {
                        let delay = policy.backoff_delay(attempt);
                        match sleep_within_deadline(delay, deadline, cancel).await {
                            BackoffOutcome::Slept => {
                                attempt += 1;
                                continue;
                            }
                            BackoffOutcome::Cancelled => return Err(OriginError::Cancelled),
                            BackoffOutcome::DeadlineExceeded => {
                                return Err(OriginError::Upstream(
                                    "thumbnail request exceeded overall deadline".to_string(),
                                ));
                            }
                        }
                    }
                    return Err(OriginError::Upstream(
                        "thumbnail request timed out".to_string(),
                    ));
                }
            };

            let status = resp.status();
            if status.as_u16() == 401 && !has_refreshed {
                has_refreshed = true;
                refresh_from = Some(bearer);
                continue;
            }
            if matches!(status.as_u16(), 404 | 410) {
                return Err(OriginError::NotFound);
            }
            if is_retryable_status(status) && attempt + 1 < max_attempts {
                let retry_after = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| parse_retry_after(v, SystemTime::now()));
                let delay = retry_after.unwrap_or_else(|| policy.backoff_delay(attempt));
                match sleep_within_deadline(delay, deadline, cancel).await {
                    BackoffOutcome::Slept => {
                        attempt += 1;
                        continue;
                    }
                    BackoffOutcome::Cancelled => return Err(OriginError::Cancelled),
                    BackoffOutcome::DeadlineExceeded => {
                        let detail =
                            error_body_detail(resp, deadline, policy.per_attempt_timeout, cancel)
                                .await?;
                        return Err(OriginError::Upstream(format!(
                            "thumbnail fetch returned HTTP {status} for media key {media_key} (Retry-After exceeds deadline): {detail}"
                        )));
                    }
                }
            }
            if !status.is_success() {
                let detail =
                    error_body_detail(resp, deadline, policy.per_attempt_timeout, cancel).await?;
                return Err(OriginError::Upstream(format!(
                    "thumbnail fetch returned HTTP {status} for media key {media_key}: {detail}"
                )));
            }

            let content_type_raw = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok());
            let content_type = validate_image_content_type(content_type_raw)?;

            // Reject early on Content-Length when declared over cap, then still
            // count streamed bytes so chunked/lying headers cannot bypass it.
            if let Some(declared) = resp.content_length()
                && declared > max_bytes
            {
                return Err(OriginError::TooLarge { max_bytes });
            }

            let mut total: u64 = 0;
            loop {
                let remaining = remaining_until(deadline).ok_or_else(|| {
                    OriginError::Upstream("thumbnail stream exceeded overall deadline".to_string())
                })?;
                let chunk_timeout = remaining.min(policy.per_attempt_timeout);
                let chunk = match run_cancellable_timeout(chunk_timeout, cancel, resp.chunk()).await
                {
                    CancellableTimeout::Ready(res) => res.map_err(|e| {
                        OriginError::Upstream(format!("thumbnail stream failed: {e}"))
                    })?,
                    CancellableTimeout::TimedOut => {
                        return Err(OriginError::Upstream(
                            "thumbnail stream timed out before completing".to_string(),
                        ));
                    }
                    CancellableTimeout::Cancelled => return Err(OriginError::Cancelled),
                };
                let Some(chunk) = chunk else { break };
                let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                if total.saturating_add(chunk_len) > max_bytes {
                    return Err(OriginError::TooLarge { max_bytes });
                }
                out.write_all(&chunk).await.map_err(|e| {
                    OriginError::Upstream(format!("failed writing thumbnail chunk: {e}"))
                })?;
                total = total.saturating_add(chunk_len);
            }
            if total == 0 {
                return Err(OriginError::Upstream(
                    "thumbnail response body was empty".to_string(),
                ));
            }
            out.flush()
                .await
                .map_err(|e| OriginError::Upstream(format!("failed flushing thumbnail: {e}")))?;

            return Ok(FetchMeta {
                content_type,
                bytes: total,
            });
        }
    }

    /// Convenience in-memory wrapper over [`Self::fetch_thumbnail_to`].
    pub async fn fetch_thumbnail(
        &self,
        auth: &AccountAuth,
        media_key: &str,
        width: u64,
        height: u64,
        content_version: u64,
    ) -> AppResult<(Vec<u8>, Option<String>)> {
        let mut buf: Vec<u8> = Vec::new();
        let never = CancellationToken::new();
        let meta = self
            .fetch_thumbnail_to(
                auth,
                media_key,
                width,
                height,
                content_version,
                MAX_IMAGE_BODY,
                &mut buf,
                &never,
            )
            .await
            .map_err(|e| match e {
                OriginError::NotFound => AppError::NotFound,
                OriginError::NeedsRelink => AppError::NeedsRelink,
                OriginError::Cancelled => AppError::Cancelled,
                OriginError::InvalidContentType(_)
                | OriginError::TooLarge { .. }
                | OriginError::Upstream(_) => AppError::Upstream(e.to_string()),
            })?;
        Ok((buf, Some(meta.content_type)))
    }
}

enum CancellableTimeout<T> {
    Ready(T),
    TimedOut,
    Cancelled,
}

async fn run_cancellable_timeout<F>(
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

fn remaining_until(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackoffOutcome {
    Slept,
    DeadlineExceeded,
    Cancelled,
}

/// Sleep for `delay` only if it fits strictly before `deadline`, waking
/// immediately if `cancel` is signalled.
async fn sleep_within_deadline(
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

fn validate_media_key(media_key: &str) -> Result<(), OriginError> {
    if media_key.is_empty()
        || media_key.len() > MAX_MEDIA_KEY_LEN
        || !media_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(OriginError::Upstream(
            "invalid media_key for thumbnail URL".to_string(),
        ));
    }
    Ok(())
}

/// The spike-verified thumbnail URL: `=k-sg-w{w}-h{h}-rj[-iv{cv}]-no`.
///
/// Validates `media_key` against `[A-Za-z0-9_-]{1,512}` so untrusted
/// second-order keys cannot inject path segments, traversal (`..`), query
/// parameters, fragments, or `=` image options into an authenticated request.
pub fn thumbnail_url(
    base: &str,
    media_key: &str,
    width: u64,
    height: u64,
    content_version: u64,
) -> Result<String, OriginError> {
    validate_media_key(media_key)?;
    let mut url = format!(
        "{}/{media_key}=k-sg-w{width}-h{height}-rj",
        base.trim_end_matches('/')
    );
    if content_version != 0 {
        url += &format!("-iv{content_version}");
    }
    url += "-no";
    Ok(url)
}

enum ReadCappedError {
    TooLarge,
    Timeout,
    Cancelled,
    Transport(reqwest::Error),
}

/// Read a response body with a hard cap and per-chunk/overall deadline
/// (counted as chunks arrive, never trusting Content-Length).
async fn read_capped(
    mut resp: reqwest::Response,
    max: usize,
    deadline: Instant,
    per_attempt_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, ReadCappedError> {
    let mut body: Vec<u8> = Vec::new();
    loop {
        if cancel.is_cancelled() {
            return Err(ReadCappedError::Cancelled);
        }
        let Some(remaining) = remaining_until(deadline) else {
            return Err(ReadCappedError::Timeout);
        };
        let chunk_timeout = remaining.min(per_attempt_timeout);
        let chunk = match run_cancellable_timeout(chunk_timeout, cancel, resp.chunk()).await {
            CancellableTimeout::Ready(res) => res.map_err(ReadCappedError::Transport)?,
            CancellableTimeout::TimedOut => return Err(ReadCappedError::Timeout),
            CancellableTimeout::Cancelled => return Err(ReadCappedError::Cancelled),
        };
        let Some(chunk) = chunk else { break };
        if body.len().saturating_add(chunk.len()) > max {
            return Err(ReadCappedError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Read a failed response body for the error message, never letting a slow or
/// oversized error body delay the failure past the request deadline.
async fn error_body_detail(
    resp: reqwest::Response,
    deadline: Instant,
    per_attempt_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<String, OriginError> {
    Ok(
        match read_capped(resp, MAX_ERROR_BODY, deadline, per_attempt_timeout, cancel).await {
            Ok(bytes) => body_excerpt(&bytes),
            Err(ReadCappedError::TooLarge) => {
                format!("body exceeds the {MAX_ERROR_BODY}-byte diagnostic cap")
            }
            Err(ReadCappedError::Cancelled) => return Err(OriginError::Cancelled),
            Err(ReadCappedError::Timeout | ReadCappedError::Transport(_)) => {
                "unreadable body".to_string()
            }
        },
    )
}

/// Render an untrusted error body as one bounded, single-line excerpt.
fn body_excerpt(bytes: &[u8]) -> String {
    let mut chars: Vec<char> = String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if c.is_control() || c.is_whitespace() {
                ' '
            } else {
                c
            }
        })
        .collect();
    chars.dedup_by(|current, previous| *previous == ' ' && *current == ' ');
    if chars.len() > ERROR_EXCERPT_CHARS {
        chars.truncate(ERROR_EXCERPT_CHARS);
        chars.push('…');
    }
    let excerpt: String = chars.into_iter().collect();
    let excerpt = excerpt.trim();
    if excerpt.is_empty() {
        "empty body".to_string()
    } else {
        excerpt.to_string()
    }
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::crypto::SecretText;
    use crate::providers::google::auth::{AuthEndpoints, GoogleAuth};

    use super::*;

    const FUTURE_EXPIRY: i64 = 4_102_444_800;

    async fn setup_api(server: &MockServer, policy: RetryPolicy) -> (GoogleApi, AccountAuth) {
        let client = http_client().expect("client");
        let auth = GoogleAuth::with_parts(client.clone(), AuthEndpoints::under_base(&server.uri()));
        let account_auth = AccountAuth::new(
            auth,
            "a@b.c".to_string(),
            SecretText::new("master"),
            "0123456789abcdef".to_string(),
        );
        let api = GoogleApi::with_parts(
            client,
            ApiEndpoints {
                library: format!("{}/library", server.uri()),
                thumbnail_base: format!("{}/gpa", server.uri()),
            },
        )
        .with_retry_policy(policy);
        (api, account_auth)
    }

    fn fast_policy() -> RetryPolicy {
        RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            per_attempt_timeout: Duration::from_secs(2),
            overall_deadline: Duration::from_secs(5),
            use_jitter: false,
        }
    }

    async fn mount_bearer(server: &MockServer, token: &str, times: u64) {
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("Auth={token}\nExpiry={FUTURE_EXPIRY}\n")),
            )
            .up_to_n_times(times)
            .mount(server)
            .await;
    }

    #[test]
    fn thumbnail_url_shape() {
        assert_eq!(
            thumbnail_url("https://ap2.googleusercontent.com/gpa", "KEY", 512, 384, 0)
                .expect("valid key"),
            "https://ap2.googleusercontent.com/gpa/KEY=k-sg-w512-h384-rj-no"
        );
        assert_eq!(
            thumbnail_url("https://x/gpa/", "AF1Qip_abc-123", 512, 384, 9).expect("valid key"),
            "https://x/gpa/AF1Qip_abc-123=k-sg-w512-h384-rj-iv9-no"
        );
    }

    #[test]
    fn parse_retry_after_handles_seconds_and_http_date() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(parse_retry_after("42", now), Some(Duration::from_secs(42)));
        let future_date = httpdate::fmt_http_date(now + Duration::from_secs(15));
        assert_eq!(
            parse_retry_after(&future_date, now),
            Some(Duration::from_secs(15))
        );
        assert_eq!(parse_retry_after("nonsense", now), None);
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_streams_valid_image() {
        let server = MockServer::start().await;
        mount_bearer(&server, "tok-1", 1).await;
        Mock::given(method("GET"))
            .and(path("/gpa/KEY=k-sg-w1920-h1080-rj-iv2-no"))
            .and(header("authorization", "Bearer tok-1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/jpeg; charset=binary")
                    .set_body_bytes(b"\xff\xd8\xff\xe0jpeg-bytes".to_vec()),
            )
            .expect(1)
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, fast_policy()).await;
        let mut out = Vec::new();
        let cancel = CancellationToken::new();
        let meta = api
            .fetch_thumbnail_to(&auth, "KEY", 1920, 1080, 2, 1024, &mut out, &cancel)
            .await
            .expect("fetch");
        assert_eq!(meta.content_type, "image/jpeg");
        assert_eq!(meta.bytes, 14);
        assert_eq!(out, b"\xff\xd8\xff\xe0jpeg-bytes");
        server.verify().await;
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_refreshes_bearer_once_on_401() {
        let server = MockServer::start().await;
        mount_bearer(&server, "stale-tok", 1).await;
        mount_bearer(&server, "fresh-tok", 1).await;
        Mock::given(method("GET"))
            .and(header("authorization", "Bearer stale-tok"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(header("authorization", "Bearer fresh-tok"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/jpeg")
                    .set_body_bytes(b"ok-img".to_vec()),
            )
            .expect(1)
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, fast_policy()).await;
        let mut out = Vec::new();
        let cancel = CancellationToken::new();
        let meta = api
            .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
            .await
            .expect("refreshed");
        assert_eq!(meta.bytes, 6);
        assert_eq!(out, b"ok-img");
        server.verify().await;
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_retries_503_with_retry_after_and_succeeds() {
        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "0"))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/webp")
                    .set_body_bytes(b"RIFFwebp".to_vec()),
            )
            .expect(1)
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, fast_policy()).await;
        let mut out = Vec::new();
        let cancel = CancellationToken::new();
        let meta = api
            .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
            .await
            .expect("retried ok");
        assert_eq!(meta.content_type, "image/webp");
        assert_eq!(out, b"RIFFwebp");
        server.verify().await;
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_fails_fast_when_retry_after_exceeds_deadline() {
        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "3600"))
            .expect(1)
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, fast_policy()).await;
        let mut out = Vec::new();
        let cancel = CancellationToken::new();
        let err = api
            .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
            .await
            .expect_err("must fail fast");
        assert!(matches!(err, OriginError::Upstream(_)), "{err:?}");
        assert!(out.is_empty());
        server.verify().await;
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_does_not_retry_404_or_redirect() {
        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;
        Mock::given(method("GET"))
            .and(path("/gpa/MISSING=k-sg-w100-h100-rj-no"))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/gpa/REDIR=k-sg-w100-h100-rj-no"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/other"))
            .expect(1)
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, fast_policy()).await;
        let mut out = Vec::new();
        let cancel = CancellationToken::new();
        assert_eq!(
            api.fetch_thumbnail_to(&auth, "MISSING", 100, 100, 0, 1024, &mut out, &cancel)
                .await,
            Err(OriginError::NotFound)
        );
        let err = api
            .fetch_thumbnail_to(&auth, "REDIR", 100, 100, 0, 1024, &mut out, &cancel)
            .await
            .expect_err("redirect rejected");
        assert!(matches!(err, OriginError::Upstream(_)));
        server.verify().await;
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_error_names_media_key_and_single_line_body_excerpt() {
        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;
        let body = format!(
            "<html>\n\t\x1b[31mGoogle Error {}\r\n</html>",
            "x".repeat(400)
        );
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500).set_body_string(body))
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, fast_policy()).await;
        let mut out = Vec::new();
        let cancel = CancellationToken::new();
        let err = api
            .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
            .await
            .expect_err("500 must fail");
        let msg = match err {
            OriginError::Upstream(msg) => Some(msg),
            OriginError::NotFound
            | OriginError::NeedsRelink
            | OriginError::InvalidContentType(_)
            | OriginError::TooLarge { .. }
            | OriginError::Cancelled => None,
        }
        .expect("500 must be an Upstream error");
        let excerpt = msg
            .strip_prefix(
                "thumbnail fetch returned HTTP 500 Internal Server Error for media key KEY: ",
            )
            .expect("message must carry the media key");
        assert!(excerpt.starts_with("<html> [31mGoogle Error "), "{excerpt}");
        assert_eq!(excerpt.chars().count(), ERROR_EXCERPT_CHARS + 1);
        assert!(excerpt.ends_with('…'));
        assert!(!excerpt.chars().any(char::is_control), "{excerpt}");
        assert!(!excerpt.contains("  "), "{excerpt}");
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_error_reports_oversized_body_without_excerpt() {
        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(500).set_body_string("y".repeat(MAX_ERROR_BODY + 1)),
            )
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, fast_policy()).await;
        let mut out = Vec::new();
        let cancel = CancellationToken::new();
        let err = api
            .fetch_thumbnail_to(&auth, "BIG", 100, 100, 0, 1024, &mut out, &cancel)
            .await
            .expect_err("500 must fail");
        assert_eq!(
            err,
            OriginError::Upstream(format!(
                "thumbnail fetch returned HTTP 500 Internal Server Error for media key BIG: body exceeds the {MAX_ERROR_BODY}-byte diagnostic cap"
            ))
        );
    }

    #[test]
    fn body_excerpt_handles_empty_and_invalid_utf8() {
        assert_eq!(body_excerpt(b""), "empty body");
        assert_eq!(body_excerpt(b" \n\t"), "empty body");
        assert_eq!(body_excerpt(b"\xff\xfe err "), "\u{FFFD}\u{FFFD} err");
        assert_eq!(
            body_excerpt(&[b'a'; ERROR_EXCERPT_CHARS]),
            "a".repeat(ERROR_EXCERPT_CHARS)
        );
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_rejects_non_image_and_oversize() {
        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;
        Mock::given(method("GET"))
            .and(path("/gpa/HTML=k-sg-w100-h100-rj-no"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/html")
                    .set_body_string("<html>nope</html>"),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/gpa/BIG=k-sg-w100-h100-rj-no"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/jpeg")
                    .set_body_bytes(vec![0xAA; 101]),
            )
            .expect(1)
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, fast_policy()).await;
        let mut out = Vec::new();
        let cancel = CancellationToken::new();
        assert!(matches!(
            api.fetch_thumbnail_to(&auth, "HTML", 100, 100, 0, 100, &mut out, &cancel)
                .await,
            Err(OriginError::InvalidContentType(_))
        ));
        assert!(out.is_empty());

        assert_eq!(
            api.fetch_thumbnail_to(&auth, "BIG", 100, 100, 0, 100, &mut out, &cancel)
                .await,
            Err(OriginError::TooLarge { max_bytes: 100 })
        );
        server.verify().await;
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_and_deadline_sleep_are_bounded() {
        let policy = RetryPolicy {
            max_attempts: 4,
            base_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(1),
            per_attempt_timeout: Duration::from_secs(2),
            overall_deadline: Duration::from_secs(5),
            use_jitter: false,
        };
        assert_eq!(policy.backoff_delay(0), Duration::from_millis(200));
        assert_eq!(policy.backoff_delay(1), Duration::from_millis(400));
        assert_eq!(policy.backoff_delay(2), Duration::from_millis(800));
        assert_eq!(policy.backoff_delay(3), Duration::from_secs(1)); // capped

        let start = Instant::now();
        let deadline = start + Duration::from_secs(2);
        let cancel = CancellationToken::new();
        assert_eq!(
            sleep_within_deadline(Duration::from_secs(1), deadline, &cancel).await,
            BackoffOutcome::Slept
        );
        assert_eq!(start.elapsed(), Duration::from_secs(1));
        // A delay past the remaining 1s must fail immediately without sleeping.
        assert_eq!(
            sleep_within_deadline(Duration::from_secs(5), deadline, &cancel).await,
            BackoffOutcome::DeadlineExceeded
        );
        assert_eq!(start.elapsed(), Duration::from_secs(1));
    }

    #[test]
    fn thumbnail_url_rejects_malicious_media_keys() {
        let bad_keys = [
            "",
            "a/b",
            "../secret",
            "..",
            ".",
            "key?foo=1",
            "key#frag",
            "key=d",
            "key%2fother",
            "key\\other",
            "key with space",
            "key\r\nX-Injected: 1",
        ];
        for bad in bad_keys {
            assert!(
                thumbnail_url("https://ap2.googleusercontent.com/gpa", bad, 512, 384, 0).is_err(),
                "expected invalid media_key {bad:?} to be rejected"
            );
        }
        let oversize = "a".repeat(MAX_MEDIA_KEY_LEN + 1);
        assert!(
            thumbnail_url(
                "https://ap2.googleusercontent.com/gpa",
                &oversize,
                512,
                384,
                0
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_rejects_invalid_media_key_before_auth_or_http() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, fast_policy()).await;
        let mut out = Vec::new();
        let cancel = CancellationToken::new();
        let err = api
            .fetch_thumbnail_to(&auth, "../other?x=1", 100, 100, 0, 1024, &mut out, &cancel)
            .await
            .expect_err("invalid media_key must be rejected");
        assert!(matches!(err, OriginError::Upstream(_)), "{err:?}");
        assert!(out.is_empty());
        server.verify().await;
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_does_not_remint_bearer_on_post_401_retry() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("Auth=stale-tok\nExpiry={FUTURE_EXPIRY}\n")),
            )
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("Auth=fresh-tok\nExpiry={FUTURE_EXPIRY}\n")),
            )
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(header("authorization", "Bearer stale-tok"))
            .respond_with(ResponseTemplate::new(401))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(header("authorization", "Bearer fresh-tok"))
            .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "0"))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(header("authorization", "Bearer fresh-tok"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/jpeg")
                    .set_body_bytes(b"retried-after-401".to_vec()),
            )
            .expect(1)
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, fast_policy()).await;
        let mut out = Vec::new();
        let cancel = CancellationToken::new();
        let meta = api
            .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
            .await
            .expect("should succeed after 401 -> 503 -> 200");
        assert_eq!(meta.bytes, 17);
        assert_eq!(out, b"retried-after-401");

        let bearer_calls = server
            .received_requests()
            .await
            .expect("recorded requests")
            .into_iter()
            .filter(|r| r.url.path() == "/bearer")
            .count();
        assert_eq!(
            bearer_calls, 2,
            "expected initial mint + single refresh, got {bearer_calls}"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_retries_after_per_attempt_timeout_and_succeeds() {
        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/jpeg")
                    .set_body_bytes(b"slow-first".to_vec())
                    .set_delay(Duration::from_millis(400)),
            )
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/jpeg")
                    .set_body_bytes(b"fast-second".to_vec()),
            )
            .expect(1)
            .mount(&server)
            .await;

        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            per_attempt_timeout: Duration::from_millis(100),
            overall_deadline: Duration::from_secs(5),
            use_jitter: false,
        };
        let (api, auth) = setup_api(&server, policy).await;
        let mut out = Vec::new();
        let cancel = CancellationToken::new();
        let meta = api
            .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
            .await
            .expect("second attempt should succeed after first times out");
        assert_eq!(meta.content_type, "image/jpeg");
        assert_eq!(out, b"fast-second");
        server.verify().await;
    }

    fn minimal_library_page_bytes(sync_token: &str) -> Vec<u8> {
        use super::super::wire::{Wire, encode_fields};
        let inner = encode_fields(&vec![(6, Wire::Len(sync_token.as_bytes().to_vec()))]);
        encode_fields(&vec![(1, Wire::Len(inner))])
    }

    #[tokio::test]
    async fn post_library_retries_transient_503_and_401_without_reminting() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("Auth=stale-tok\nExpiry={FUTURE_EXPIRY}\n")),
            )
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/bearer"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(format!("Auth=fresh-tok\nExpiry={FUTURE_EXPIRY}\n")),
            )
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/library"))
            .and(header("authorization", "Bearer stale-tok"))
            .respond_with(ResponseTemplate::new(401))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/library"))
            .and(header("authorization", "Bearer fresh-tok"))
            .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "0"))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/library"))
            .and(header("authorization", "Bearer fresh-tok"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(minimal_library_page_bytes("sync-ok")),
            )
            .expect(1)
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, fast_policy()).await;
        let cancel = CancellationToken::new();
        let page = api
            .library_state(&auth, "", &cancel)
            .await
            .expect("library_state should succeed after 401 -> 503 -> 200");
        assert_eq!(page.sync_token, "sync-ok");

        let bearer_calls = server
            .received_requests()
            .await
            .expect("recorded requests")
            .into_iter()
            .filter(|r| r.url.path() == "/bearer")
            .count();
        assert_eq!(bearer_calls, 2);
        server.verify().await;
    }

    #[tokio::test]
    async fn post_library_retries_per_attempt_timeout_and_does_not_retry_400() {
        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;

        // First call: attempt 0 hangs past per_attempt_timeout, attempt 1 succeeds.
        Mock::given(method("POST"))
            .and(path("/library"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(minimal_library_page_bytes("too-slow"))
                    .set_delay(Duration::from_millis(400)),
            )
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/library"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(minimal_library_page_bytes("fast-ok")),
            )
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        // Second call: non-retryable 400 fails immediately without retry.
        Mock::given(method("POST"))
            .and(path("/library"))
            .respond_with(ResponseTemplate::new(400))
            .expect(1)
            .mount(&server)
            .await;

        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            per_attempt_timeout: Duration::from_millis(100),
            overall_deadline: Duration::from_secs(5),
            use_jitter: false,
        };
        let (api, auth) = setup_api(&server, policy).await;
        let cancel = CancellationToken::new();
        let page = api
            .library_state(&auth, "", &cancel)
            .await
            .expect("retry after timeout should succeed");
        assert_eq!(page.sync_token, "fast-ok");

        let err = api
            .library_state(&auth, "", &cancel)
            .await
            .expect_err("400 must not be retried");
        assert!(matches!(err, AppError::Upstream(_)), "{err:?}");
        server.verify().await;
    }

    #[tokio::test(start_paused = true)]
    async fn sleep_within_deadline_wakes_immediately_on_cancel() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(60);
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            cancel_bg.cancel();
        });
        let outcome = sleep_within_deadline(Duration::from_secs(30), deadline, &cancel).await;
        assert_eq!(outcome, BackoffOutcome::Cancelled);
        assert_eq!(start.elapsed(), Duration::from_millis(10));
    }

    #[tokio::test]
    async fn post_library_cancels_during_retry_after_sleep() {
        use std::sync::Arc;
        use tokio::sync::Notify;
        use wiremock::{Request, Respond};

        struct NotifyAndRespond {
            notified: Arc<Notify>,
        }
        impl Respond for NotifyAndRespond {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                self.notified.notify_one();
                ResponseTemplate::new(503).insert_header("retry-after", "30")
            }
        }

        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;
        let seen = Arc::new(Notify::new());
        Mock::given(method("POST"))
            .and(path("/library"))
            .respond_with(NotifyAndRespond {
                notified: Arc::clone(&seen),
            })
            .expect(1)
            .mount(&server)
            .await;

        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_secs(30),
            max_delay: Duration::from_secs(30),
            per_attempt_timeout: Duration::from_secs(18),
            overall_deadline: Duration::from_secs(60),
            use_jitter: false,
        };
        let (api, auth) = setup_api(&server, policy).await;
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let seen_wait = Arc::clone(&seen);
        tokio::spawn(async move {
            seen_wait.notified().await;
            // Yield briefly so post_library enters sleep_within_deadline.
            tokio::task::yield_now().await;
            cancel_bg.cancel();
        });

        let started = std::time::Instant::now();
        let err = api
            .library_state(&auth, "", &cancel)
            .await
            .expect_err("must return Cancelled during Retry-After sleep");
        assert!(matches!(err, AppError::Cancelled), "unexpected: {err:?}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancellation took too long: {:?}",
            started.elapsed()
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn post_library_cancels_in_flight_slow_request() {
        use std::sync::Arc;
        use tokio::sync::Notify;
        use wiremock::{Request, Respond};

        struct SlowRespond {
            notified: Arc<Notify>,
        }
        impl Respond for SlowRespond {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                self.notified.notify_one();
                ResponseTemplate::new(200)
                    .set_body_bytes(minimal_library_page_bytes("late"))
                    .set_delay(Duration::from_secs(30))
            }
        }

        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;
        let seen = Arc::new(Notify::new());
        Mock::given(method("POST"))
            .and(path("/library"))
            .respond_with(SlowRespond {
                notified: Arc::clone(&seen),
            })
            .expect(1)
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, RetryPolicy::library_default()).await;
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let seen_wait = Arc::clone(&seen);
        tokio::spawn(async move {
            seen_wait.notified().await;
            cancel_bg.cancel();
        });

        let started = std::time::Instant::now();
        let err = api
            .library_state(&auth, "", &cancel)
            .await
            .expect_err("must cancel slow in-flight library RPC");
        assert!(matches!(err, AppError::Cancelled), "unexpected: {err:?}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancellation took too long: {:?}",
            started.elapsed()
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_cancels_during_retry_after_sleep() {
        use std::sync::Arc;
        use tokio::sync::Notify;
        use wiremock::{Request, Respond};

        struct NotifyRetryAfter {
            notified: Arc<Notify>,
        }
        impl Respond for NotifyRetryAfter {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                self.notified.notify_one();
                ResponseTemplate::new(429).insert_header("retry-after", "30")
            }
        }

        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;
        let seen = Arc::new(Notify::new());
        Mock::given(method("GET"))
            .respond_with(NotifyRetryAfter {
                notified: Arc::clone(&seen),
            })
            .expect(1)
            .mount(&server)
            .await;

        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_secs(30),
            max_delay: Duration::from_secs(30),
            per_attempt_timeout: Duration::from_secs(18),
            overall_deadline: Duration::from_secs(60),
            use_jitter: false,
        };
        let (api, auth) = setup_api(&server, policy).await;
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let seen_wait = Arc::clone(&seen);
        tokio::spawn(async move {
            seen_wait.notified().await;
            tokio::task::yield_now().await;
            cancel_bg.cancel();
        });

        let started = std::time::Instant::now();
        let mut out = Vec::new();
        let err = api
            .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
            .await
            .expect_err("must cancel during Retry-After sleep");
        assert_eq!(err, OriginError::Cancelled);
        assert!(out.is_empty());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancellation took too long: {:?}",
            started.elapsed()
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn fetch_thumbnail_to_cancels_in_flight_slow_request() {
        use std::sync::Arc;
        use tokio::sync::Notify;
        use wiremock::{Request, Respond};

        struct SlowImage {
            notified: Arc<Notify>,
        }
        impl Respond for SlowImage {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                self.notified.notify_one();
                ResponseTemplate::new(200)
                    .insert_header("content-type", "image/jpeg")
                    .set_body_bytes(b"late-img".to_vec())
                    .set_delay(Duration::from_secs(30))
            }
        }

        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;
        let seen = Arc::new(Notify::new());
        Mock::given(method("GET"))
            .respond_with(SlowImage {
                notified: Arc::clone(&seen),
            })
            .expect(1)
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, RetryPolicy::default()).await;
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let seen_wait = Arc::clone(&seen);
        tokio::spawn(async move {
            seen_wait.notified().await;
            cancel_bg.cancel();
        });

        let started = std::time::Instant::now();
        let mut out = Vec::new();
        let err = api
            .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
            .await
            .expect_err("must cancel slow in-flight thumbnail request");
        assert_eq!(err, OriginError::Cancelled);
        assert!(out.is_empty());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancellation took too long: {:?}",
            started.elapsed()
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn post_library_maps_400_and_410_with_token_to_sync_token_rejected() {
        let server = MockServer::start().await;
        mount_bearer(&server, "tok", 1).await;

        Mock::given(method("POST"))
            .and(path("/library"))
            .respond_with(ResponseTemplate::new(400))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/library"))
            .respond_with(ResponseTemplate::new(410))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/library"))
            .respond_with(ResponseTemplate::new(400))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;

        let (api, auth) = setup_api(&server, fast_policy()).await;
        let cancel = CancellationToken::new();

        // Non-empty sync_token + 400 -> SyncTokenRejected.
        let err = api
            .library_state(&auth, "STALE_SYNC", &cancel)
            .await
            .expect_err("stale sync token must fail");
        assert!(
            matches!(err, AppError::SyncTokenRejected(_)),
            "expected SyncTokenRejected, got {err:?}"
        );

        // Non-empty resume_token + 410 -> SyncTokenRejected.
        let err = api
            .library_page_init(&auth, "STALE_RESUME", &cancel)
            .await
            .expect_err("stale resume token must fail");
        assert!(
            matches!(err, AppError::SyncTokenRejected(_)),
            "expected SyncTokenRejected, got {err:?}"
        );

        // Empty sync_token (fresh init) + 400 -> plain Upstream (no token was sent).
        let err = api
            .library_state(&auth, "", &cancel)
            .await
            .expect_err("fresh init 400 must fail");
        assert!(
            matches!(err, AppError::Upstream(_)),
            "expected Upstream for empty token, got {err:?}"
        );
        server.verify().await;
    }
}
