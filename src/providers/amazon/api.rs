//! Amazon Photos HTTP client for account verification, photo library search,
//! and streaming image fetches.
//!
//! Resilience:
//! - Connect timeout 5s, overall deadline 60s for search pages and 30s for
//!   image fetches, redirects disabled (`Policy::none()`), hard body caps
//!   (64 KiB info, 16 MiB search page, up to 64 MiB image).
//! - Retries come from the shared layer ([`crate::providers::http`]): transient
//!   transport failures, per-attempt timeouts, and `429`/`502`/`503`/`504`
//!   inside the overall deadline, with equal jitter after a `429`. Image GETs
//!   only retry before any bytes are written to `out`.
//! - On account-level endpoints, `401` and unexpected `3xx` redirects (Amazon
//!   sign-in redirect on expired cookies) map immediately to `NeedsRelink`
//!   without retrying. Per-image, only `401` does; a `403` or redirect for one
//!   node is a per-item `Upstream` failure and never condemns the account (#41).

use std::time::Duration;

use tokio::io::AsyncWrite;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::providers::error::{SyncError, SyncResult};
use crate::providers::http::{Call, ClientBuildError, HttpError, Jitter, RetryPolicy, api_client};
use crate::providers::{FetchMeta, OriginError};

use super::auth::AmazonCookies;
use super::http::{AuthScope, CookieExchange, format_http_error};
use super::parse::{AmazonSearchPage, parse_search_response, validate_node_id};

const AMAZON_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const MAX_INFO_BODY: usize = 64 * 1024;
const MAX_SEARCH_BODY: usize = 16 * 1024 * 1024;
const MAX_IMAGE_BODY: u64 = 64 * 1024 * 1024;

/// Account verification and image fetches.
fn amazon_retry_policy() -> RetryPolicy {
    RetryPolicy {
        jitter: Jitter::EqualOnRateLimit,
        ..RetryPolicy::default()
    }
}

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
        jitter: Jitter::EqualOnRateLimit,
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
    pub fn new() -> Result<Self, ClientBuildError> {
        Ok(Self {
            client: api_client()?,
            base_url_override: None,
            retry_policy: amazon_retry_policy(),
            search_retry_policy: amazon_search_retry_policy(),
        })
    }

    /// Construct with a custom HTTP client and base URL (for wiremock tests).
    pub fn with_base_url(client: reqwest::Client, base_url: impl Into<String>) -> Self {
        Self {
            client,
            base_url_override: Some(base_url.into().trim_end_matches('/').to_string()),
            retry_policy: amazon_retry_policy(),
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
    ) -> Result<(), HttpError> {
        let url = format!("{}/drive/v1/account/usage", self.drive_base_url(cookies));
        let policy = self.retry_policy;
        let mut call = Call::new(
            "Amazon account verification",
            policy,
            Instant::now() + policy.overall_deadline,
            cancel,
        );
        let mut exchange = CookieExchange::new(AuthScope::Account, || {
            self.get_authed(&url, cookies, "application/json")
                .query(&[("resourceVersion", "V2"), ("ContentType", "JSON")])
        });
        let resp = call.send(&mut exchange).await?.resp;

        let status = resp.status();
        if !status.is_success() {
            return Err(HttpError::Upstream(format_http_error(
                "Amazon account verification",
                status,
            )));
        }

        // Drain bounded body to ensure the response is well-formed and capped.
        call.read_body(resp, MAX_INFO_BODY).await?;
        Ok(())
    }

    /// Fetch one page of photos from `GET /drive/v1/search`.
    pub async fn search_photos(
        &self,
        cookies: &AmazonCookies,
        offset: u64,
        limit: u64,
        cancel: &CancellationToken,
    ) -> SyncResult<AmazonSearchPage> {
        let url = format!("{}/drive/v1/search", self.drive_base_url(cookies));
        let policy = self.search_retry_policy;
        let mut call = Call::new(
            "Amazon search",
            policy,
            Instant::now() + policy.overall_deadline,
            cancel,
        );
        let mut exchange = CookieExchange::new(AuthScope::Account, || {
            self.get_authed(&url, cookies, "application/json")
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
        });
        let resp = call.send(&mut exchange).await?.resp;

        let status = resp.status();
        if !status.is_success() {
            return Err(SyncError::Upstream(format_http_error(
                "Amazon search",
                status,
            )));
        }

        let bytes = call.read_body(resp, MAX_SEARCH_BODY).await?;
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
        let mut call = Call::new(
            "Amazon image fetch",
            policy,
            Instant::now() + policy.overall_deadline,
            cancel,
        );
        let mut exchange = CookieExchange::new(AuthScope::PerItem, || {
            self.get_authed(&url, cookies, "image/*")
        });
        let resp = call.send(&mut exchange).await?.resp;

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
        call.stream_image(resp, cap, out).await
    }
}
