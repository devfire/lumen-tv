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

mod body;
mod library;
mod retry;
mod thumbnail;
mod video;

#[cfg(test)]
mod tests;

pub use retry::{RetryPolicy, parse_retry_after};
pub use thumbnail::thumbnail_url;
pub use video::{VideoQuality, VideoStreamAttempt, validate_range_header, video_url};

use std::time::Duration;

use crate::error::{AppError, AppResult};

const LIBRARY_ENDPOINT: &str =
    "https://photosdata-pa.googleapis.com/6439526531001121323/18047484249733410717";
const THUMBNAIL_BASE: &str = "https://ap2.googleusercontent.com/gpa";
const PHOTOS_USER_AGENT: &str = "com.google.android.apps.photos/49029607 (Linux; U; Android 9; en_US; Pixel XL; Build/PQ2A.190205.001; Cronet/127.0.6510.5) (gzip)";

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

/// Build the HTTP client for library/image calls.
pub fn http_client() -> AppResult<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(60))
        .gzip(true)
        .build()
        .map_err(|e| AppError::Internal(format!("failed to build HTTP client: {e}")))
}

/// Build the HTTP client for streaming video CDN responses (no total request
/// timeout so long videos stream cleanly; per-header and per-chunk timeouts
/// are enforced explicitly, redirects disabled, gzip disabled for clean
/// `Range` / `Content-Length` proxying).
pub fn video_stream_http_client() -> AppResult<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| AppError::Internal(format!("failed to build video HTTP client: {e}")))
}

#[derive(Clone)]
pub struct GoogleApi {
    client: reqwest::Client,
    stream_client: reqwest::Client,
    endpoints: ApiEndpoints,
    retry_policy: RetryPolicy,
    library_retry_policy: RetryPolicy,
}

impl GoogleApi {
    pub fn new() -> AppResult<Self> {
        Ok(Self {
            client: http_client()?,
            stream_client: video_stream_http_client()?,
            endpoints: ApiEndpoints::default(),
            retry_policy: RetryPolicy::default(),
            library_retry_policy: RetryPolicy::library_default(),
        })
    }

    pub fn with_parts(
        client: reqwest::Client,
        stream_client: reqwest::Client,
        endpoints: ApiEndpoints,
    ) -> Self {
        Self {
            stream_client,
            client,
            endpoints,
            retry_policy: RetryPolicy::default(),
            library_retry_policy: RetryPolicy::library_default(),
        }
    }

    #[must_use = "builder returns a new GoogleApi with the configured retry policy"]
    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self.library_retry_policy = retry_policy;
        self
    }

    #[must_use = "builder returns a new GoogleApi with the configured library retry policy"]
    pub fn with_library_retry_policy(mut self, library_retry_policy: RetryPolicy) -> Self {
        self.library_retry_policy = library_retry_policy;
        self
    }
}
