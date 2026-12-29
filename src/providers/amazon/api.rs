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
//! - On account-level endpoints, `401` and unexpected `3xx` redirects (Amazon
//!   sign-in redirect on expired cookies) map immediately to `NeedsRelink`
//!   without retrying. Per-image, only `401` does; a `403` or redirect for one
//!   node is a per-item `Upstream` failure and never condemns the account (#41).

use std::time::Duration;

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::{AppError, AppResult};
use crate::providers::google::api::{RetryPolicy, http_client};
use crate::providers::{FetchMeta, OriginError, validate_image_content_type};

use super::auth::AmazonCookies;
use super::http::{
    AuthScope, Cancellable, SendError, format_http_error, read_capped_bytes, remaining_until,
    run_cancellable_timeout, send_with_retry,
};
use super::parse::{AmazonSearchPage, parse_search_response, validate_node_id};

const AMAZON_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const MAX_INFO_BODY: usize = 64 * 1024;
const MAX_SEARCH_BODY: usize = 16 * 1024 * 1024;
const MAX_IMAGE_BODY: u64 = 64 * 1024 * 1024;

/// Search retry policy tuned for Amazon Photos `/drive/v1/search` rate limits:
/// up to 6 attempts with 2s..30s equal-jitter backoff inside a 120s per-page
/// deadline so transient HTTP 429 bursts recover automatically.
fn amazon_search_retry_policy() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 6,
        base_delay: Duration::from_secs(2),
        max_delay: Duration::from_secs(30),
        per_attempt_timeout: Duration::from_secs(20),
        overall_deadline: Duration::from_secs(120),
        use_jitter: true,
    }
}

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
            search_retry_policy: amazon_search_retry_policy(),
        })
    }

    /// Construct with a custom HTTP client and base URL (for wiremock tests).
    pub fn with_base_url(client: reqwest::Client, base_url: impl Into<String>) -> Self {
        Self {
            client,
            base_url_override: Some(base_url.into().trim_end_matches('/').to_string()),
            retry_policy: RetryPolicy::default(),
            search_retry_policy: amazon_search_retry_policy(),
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

    fn get_authed(
        &self,
        url: &str,
        cookies: &AmazonCookies,
        accept: &str,
    ) -> reqwest::RequestBuilder {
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
        let policy = self.retry_policy;
        let deadline = Instant::now() + policy.overall_deadline;
        let resp = send_with_retry(
            "Amazon account verification",
            AuthScope::Account,
            policy,
            deadline,
            cancel,
            |remaining| {
                self.get_authed(&url, cookies, "application/json")
                    .timeout(remaining)
                    .query(&[("resourceVersion", "V2"), ("ContentType", "JSON")])
            },
        )
        .await
        .map_err(SendError::into_app_error)?;

        let status = resp.status();
        if !status.is_success() {
            return Err(AppError::Upstream(format_http_error(
                "Amazon account verification",
                status,
            )));
        }

        let body_remaining = remaining_until(deadline).ok_or_else(|| {
            AppError::Upstream("Amazon account verification exceeded overall deadline".to_string())
        })?;
        // Drain bounded body to ensure the response is well-formed and capped.
        let _body = read_capped_bytes(resp, MAX_INFO_BODY, body_remaining, cancel).await?;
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
        let deadline = Instant::now() + policy.overall_deadline;
        let resp = send_with_retry(
            "Amazon search",
            AuthScope::Account,
            policy,
            deadline,
            cancel,
            |remaining| {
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
            },
        )
        .await
        .map_err(SendError::into_app_error)?;

        let status = resp.status();
        if !status.is_success() {
            return Err(AppError::Upstream(format_http_error(
                "Amazon search",
                status,
            )));
        }

        let body_remaining = remaining_until(deadline).ok_or_else(|| {
            AppError::Upstream("Amazon search exceeded overall deadline".to_string())
        })?;
        let bytes = read_capped_bytes(resp, MAX_SEARCH_BODY, body_remaining, cancel).await?;
        parse_search_response(&bytes)
    }

    /// Stream an image from `GET {cdproxy}/nodes/{node_id}/content?viewBox={w},{h}`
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
        let deadline = Instant::now() + policy.overall_deadline;

        let mut resp = send_with_retry(
            "Amazon image fetch",
            AuthScope::PerItem,
            policy,
            deadline,
            cancel,
            |remaining| self.get_authed(&url, cookies, "image/*").timeout(remaining),
        )
        .await
        .map_err(SendError::into_origin_error)?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(OriginError::NotFound);
        }
        if !status.is_success() {
            return Err(OriginError::Upstream(format_http_error(
                "Amazon image fetch",
                status,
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
                OriginError::Upstream("Amazon image stream exceeded overall deadline".to_string())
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

        Ok(FetchMeta {
            content_type,
            bytes: total,
        })
    }
}
