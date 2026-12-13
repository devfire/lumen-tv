//! Thumbnail/image streaming fetch and media-key URL validation.

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::{AppError, AppResult};
use crate::providers::{FetchMeta, OriginError, validate_image_content_type};

use super::super::auth::{AccountAuth, AuthError};
use super::body::error_body_detail;
use super::retry::{
    BackoffOutcome, BearerError, BearerRefreshState, CancellableTimeout, is_retryable_status,
    remaining_until, retry_after_header, run_cancellable_timeout, sleep_within_deadline,
};
use super::{GoogleApi, PHOTOS_USER_AGENT};

const MAX_IMAGE_BODY: u64 = 64 * 1024 * 1024;
pub(super) const MAX_MEDIA_KEY_LEN: usize = 512;

fn map_auth_error(err: AuthError) -> OriginError {
    if err.is_relink() {
        OriginError::NeedsRelink
    } else {
        OriginError::Upstream(err.to_string())
    }
}

pub(super) fn validate_media_key(media_key: &str) -> Result<(), OriginError> {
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

impl GoogleApi {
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
        let mut bearer_state = BearerRefreshState::new();
        let mut attempt = 0usize;

        loop {
            if cancel.is_cancelled() {
                return Err(OriginError::Cancelled);
            }
            let remaining = remaining_until(deadline).ok_or_else(|| {
                OriginError::Upstream("thumbnail fetch exceeded overall deadline".to_string())
            })?;
            let auth_timeout = remaining.min(policy.per_attempt_timeout);

            let bearer = match bearer_state.acquire(auth, auth_timeout, cancel).await {
                Ok(bearer) => bearer,
                Err(BearerError::Auth(err)) => return Err(map_auth_error(err)),
                Err(BearerError::TimedOut(op)) => {
                    return Err(OriginError::Upstream(op.timeout_message().to_string()));
                }
                Err(BearerError::Cancelled) => return Err(OriginError::Cancelled),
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
            if status.as_u16() == 401 && bearer_state.on_unauthorized(bearer) {
                continue;
            }
            if matches!(status.as_u16(), 404 | 410) {
                return Err(OriginError::NotFound);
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
