//! Google Photos library RPCs (`get_library_state`, `get_library_page_init`,
//! `get_library_page`) and the thumbnail/image fetch, over the generic wire
//! codec with committed request templates.
//!
//! Resilience (PLAN.md + `rust-resilient-services`):
//! - Connect 5s, total 60s for library pages (large payloads) and 30s overall
//!   deadline for image fetches; no redirects; hard response byte caps (32 MiB
//!   library, configurable up to 64 MiB image).
//! - Exactly one retry layer (reqwest-level retries are off): idempotent image
//!   GETs retry transient transport failures and `429`/`502`/`503`/`504` with
//!   full-jittered exponential backoff and `Retry-After` support, bounded by
//!   the overall deadline, and only before any body bytes have been written to
//!   the caller's stream.
//! - On HTTP 401 the bearer is refreshed once and the call retried once;
//!   `BadAuthentication`/`NeedsBrowser` maps to `OriginError::NeedsRelink`.

use std::time::{Duration, SystemTime};

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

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

/// Retry/deadline policy for idempotent image fetches.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub max_attempts: usize,
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub overall_deadline: Duration,
    pub use_jitter: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(4),
            overall_deadline: Duration::from_secs(30),
            use_jitter: true,
        }
    }
}

impl RetryPolicy {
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
}

impl GoogleApi {
    pub fn new() -> AppResult<Self> {
        Ok(Self {
            client: http_client()?,
            endpoints: ApiEndpoints::default(),
            retry_policy: RetryPolicy::default(),
        })
    }

    pub fn with_parts(client: reqwest::Client, endpoints: ApiEndpoints) -> Self {
        Self {
            client,
            endpoints,
            retry_policy: RetryPolicy::default(),
        }
    }

    pub fn with_retry_policy(mut self, retry_policy: RetryPolicy) -> Self {
        self.retry_policy = retry_policy;
        self
    }

    /// First call of a sync run (init or delta): carries the sync token
    /// (empty when uninitialized).
    pub async fn library_state(
        &self,
        auth: &AccountAuth,
        sync_token: &str,
    ) -> AppResult<LibraryPage> {
        let body = patch_token(STATE_TEMPLATE, 6, sync_token)?;
        self.post_library(auth, body).await
    }

    /// Init paging: resume token only.
    pub async fn library_page_init(
        &self,
        auth: &AccountAuth,
        resume_token: &str,
    ) -> AppResult<LibraryPage> {
        let body = patch_token(PAGE_INIT_TEMPLATE, 4, resume_token)?;
        self.post_library(auth, body).await
    }

    /// Delta paging within one cycle: resume + the cycle's sync token.
    pub async fn library_page(
        &self,
        auth: &AccountAuth,
        resume_token: &str,
        sync_token: &str,
    ) -> AppResult<LibraryPage> {
        let body = patch_token(PAGE_TEMPLATE, 4, resume_token)?;
        let body = patch_token(&body, 6, sync_token)?;
        self.post_library(auth, body).await
    }

    async fn post_library(&self, auth: &AccountAuth, body: Vec<u8>) -> AppResult<LibraryPage> {
        // 401 -> refresh the bearer once -> retry the call once.
        for attempt in 0..2 {
            let bearer = if attempt == 0 {
                auth.bearer().await.map_err(AppError::from)?
            } else {
                auth.refresh().await.map_err(AppError::from)?
            };
            let resp = self
                .client
                .post(&self.endpoints.library)
                .header("accept-encoding", "gzip")
                .header("Accept-Language", "en_US")
                .header("content-type", "application/x-protobuf")
                .header("User-Agent", PHOTOS_USER_AGENT)
                .header("Authorization", format!("Bearer {}", bearer.expose()))
                .header("x-goog-ext-173412678-bin", "CgcIAhClARgC")
                .header("x-goog-ext-174067345-bin", "CgIIAg==")
                .body(body.clone())
                .send()
                .await
                .map_err(|e| AppError::Upstream(format!("library request failed: {e}")))?;
            let status = resp.status();
            if status.as_u16() == 401 && attempt == 0 {
                continue;
            }
            let bytes = read_capped(resp, MAX_LIBRARY_BODY).await?;
            if !status.is_success() {
                return Err(AppError::Upstream(format!(
                    "library RPC returned HTTP {status} ({} bytes); token may be revoked or RPC shape changed",
                    bytes.len()
                )));
            }
            return parse_library_page(&bytes).map_err(AppError::from);
        }
        Err(AppError::Upstream(
            "library RPC still unauthorized after bearer refresh".to_string(),
        ))
    }

    /// Stream thumbnail/image bytes directly to `out` with an overall deadline,
    /// bounded retries on transient failures (before any bytes are written),
    /// `image/*` content-type validation, and a hard byte cap.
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
    ) -> Result<FetchMeta, OriginError> {
        let url = thumbnail_url(
            &self.endpoints.thumbnail_base,
            media_key,
            width,
            height,
            content_version,
        );
        let max_attempts = self.retry_policy.max_attempts.max(1);
        let deadline = Instant::now() + self.retry_policy.overall_deadline;
        let mut refreshed_auth = false;
        let mut attempt = 0usize;

        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| {
                    OriginError::Upstream("thumbnail fetch exceeded overall deadline".to_string())
                })?;

            let bearer = if refreshed_auth {
                tokio::time::timeout(remaining, auth.refresh())
                    .await
                    .map_err(|_| OriginError::Upstream("bearer refresh timed out".to_string()))?
                    .map_err(map_auth_error)?
            } else {
                tokio::time::timeout(remaining, auth.bearer())
                    .await
                    .map_err(|_| OriginError::Upstream("bearer mint timed out".to_string()))?
                    .map_err(map_auth_error)?
            };

            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| {
                    OriginError::Upstream("thumbnail fetch exceeded overall deadline".to_string())
                })?;

            let send_res = tokio::time::timeout(
                remaining,
                self.client
                    .get(&url)
                    .header("authorization", format!("Bearer {}", bearer.expose()))
                    .header("user-agent", PHOTOS_USER_AGENT)
                    .send(),
            )
            .await;

            let mut resp = match send_res {
                Ok(Ok(resp)) => resp,
                Ok(Err(e)) => {
                    if attempt + 1 < max_attempts {
                        let delay = self.retry_policy.backoff_delay(attempt);
                        if !sleep_within_deadline(delay, deadline).await {
                            return Err(OriginError::Upstream(format!(
                                "thumbnail request failed before deadline: {e}"
                            )));
                        }
                        attempt += 1;
                        continue;
                    }
                    return Err(OriginError::Upstream(format!(
                        "thumbnail request failed: {e}"
                    )));
                }
                Err(_) => {
                    return Err(OriginError::Upstream(
                        "thumbnail request exceeded overall deadline".to_string(),
                    ));
                }
            };

            let status = resp.status();
            if status.as_u16() == 401 && !refreshed_auth {
                refreshed_auth = true;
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
                let delay = retry_after.unwrap_or_else(|| self.retry_policy.backoff_delay(attempt));
                if !sleep_within_deadline(delay, deadline).await {
                    return Err(OriginError::Upstream(format!(
                        "thumbnail fetch returned HTTP {status} (Retry-After exceeds deadline)"
                    )));
                }
                attempt += 1;
                continue;
            }
            if !status.is_success() {
                return Err(OriginError::Upstream(format!(
                    "thumbnail fetch returned HTTP {status}"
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
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|d| !d.is_zero())
                    .ok_or_else(|| {
                        OriginError::Upstream(
                            "thumbnail stream exceeded overall deadline".to_string(),
                        )
                    })?;
                let chunk = tokio::time::timeout(remaining, resp.chunk())
                    .await
                    .map_err(|_| {
                        OriginError::Upstream(
                            "thumbnail stream exceeded overall deadline".to_string(),
                        )
                    })?
                    .map_err(|e| OriginError::Upstream(format!("thumbnail stream failed: {e}")))?;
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
        let meta = self
            .fetch_thumbnail_to(
                auth,
                media_key,
                width,
                height,
                content_version,
                MAX_IMAGE_BODY,
                &mut buf,
            )
            .await
            .map_err(|e| match e {
                OriginError::NotFound => AppError::NotFound,
                OriginError::NeedsRelink => AppError::NeedsRelink,
                OriginError::InvalidContentType(_)
                | OriginError::TooLarge { .. }
                | OriginError::Upstream(_) => AppError::Upstream(e.to_string()),
            })?;
        Ok((buf, Some(meta.content_type)))
    }
}

/// Sleep for `delay` only if it fits strictly before `deadline`. Returns
/// `false` without sleeping if waiting would exceed the deadline.
async fn sleep_within_deadline(delay: Duration, deadline: Instant) -> bool {
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return false;
    };
    if delay >= remaining {
        return false;
    }
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    true
}

/// The spike-verified thumbnail URL: `=k-sg-w{w}-h{h}-rj[-iv{cv}]-no`.
pub fn thumbnail_url(
    base: &str,
    media_key: &str,
    width: u64,
    height: u64,
    content_version: u64,
) -> String {
    let mut url = format!(
        "{}/{media_key}=k-sg-w{width}-h{height}-rj",
        base.trim_end_matches('/')
    );
    if content_version != 0 {
        url += &format!("-iv{content_version}");
    }
    url += "-no";
    url
}

/// Read a response body with a hard cap (counted as chunks arrive, never
/// trusting Content-Length).
async fn read_capped(mut resp: reqwest::Response, max: usize) -> AppResult<Vec<u8>> {
    let mut body: Vec<u8> = Vec::new();
    loop {
        let chunk = resp
            .chunk()
            .await
            .map_err(|e| AppError::Upstream(format!("response read failed: {e}")))?;
        let Some(chunk) = chunk else { break };
        if body.len().saturating_add(chunk.len()) > max {
            return Err(AppError::Upstream(format!(
                "response exceeded the {max}-byte cap"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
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
            thumbnail_url("https://ap2.googleusercontent.com/gpa", "KEY", 512, 384, 0),
            "https://ap2.googleusercontent.com/gpa/KEY=k-sg-w512-h384-rj-no"
        );
        assert_eq!(
            thumbnail_url("https://x/gpa/", "KEY", 512, 384, 9),
            "https://x/gpa/KEY=k-sg-w512-h384-rj-iv9-no"
        );
    }

    #[test]
    fn parse_retry_after_handles_seconds_and_http_date() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(
            parse_retry_after("42", now),
            Some(Duration::from_secs(42))
        );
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
        let meta = api
            .fetch_thumbnail_to(&auth, "KEY", 1920, 1080, 2, 1024, &mut out)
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
        let meta = api
            .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out)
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
        let meta = api
            .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out)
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
        let err = api
            .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out)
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
        assert_eq!(
            api.fetch_thumbnail_to(&auth, "MISSING", 100, 100, 0, 1024, &mut out)
                .await,
            Err(OriginError::NotFound)
        );
        let err = api
            .fetch_thumbnail_to(&auth, "REDIR", 100, 100, 0, 1024, &mut out)
            .await
            .expect_err("redirect rejected");
        assert!(matches!(err, OriginError::Upstream(_)));
        server.verify().await;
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
        assert!(matches!(
            api.fetch_thumbnail_to(&auth, "HTML", 100, 100, 0, 100, &mut out)
                .await,
            Err(OriginError::InvalidContentType(_))
        ));
        assert!(out.is_empty());

        assert_eq!(
            api.fetch_thumbnail_to(&auth, "BIG", 100, 100, 0, 100, &mut out)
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
            overall_deadline: Duration::from_secs(5),
            use_jitter: false,
        };
        assert_eq!(policy.backoff_delay(0), Duration::from_millis(200));
        assert_eq!(policy.backoff_delay(1), Duration::from_millis(400));
        assert_eq!(policy.backoff_delay(2), Duration::from_millis(800));
        assert_eq!(policy.backoff_delay(3), Duration::from_secs(1)); // capped

        let start = Instant::now();
        let deadline = start + Duration::from_secs(2);
        assert!(sleep_within_deadline(Duration::from_secs(1), deadline).await);
        assert_eq!(start.elapsed(), Duration::from_secs(1));
        // A delay past the remaining 1s must fail immediately without sleeping.
        assert!(!sleep_within_deadline(Duration::from_secs(5), deadline).await);
        assert_eq!(start.elapsed(), Duration::from_secs(1));
    }
}
