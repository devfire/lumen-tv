//! Google Photos transcoded video stream resolution and Range-capable proxy.
//!
//! Live spike verified that `ap2.googleusercontent.com/gpa/{media_key}=k-sg-m{itag}-iv{cv}`
//! returns a `302 Found` redirect to a short-lived signed `*.googlevideo.com` URL
//! serving a standard H.264/AAC `video/mp4` (`ftypmp42`) with full HTTP `Range` /
//! `206 Partial Content` support — even for legacy `.mts`, `.avi`, and `.mov`
//! uploads.
//!
//! Security & resilience:
//! - Redirects are followed manually (`Policy::none()`) so `Authorization` is
//!   never leaked to the CDN host, and the `Location` target is validated
//!   against `https://*.googlevideo.com` (or the test-configured base host).
//! - Signed CDN URLs contain query tokens (`sig`/`lsig`) and are never logged.
//! - Video streaming uses a dedicated HTTP client without a total body timeout
//!   (30s header timeout + 30s per-chunk idle timeout) so long videos stream
//!   cleanly without aborting at 60s.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::providers::{OriginError, VideoStatus, VideoStream, validate_video_content_type};

use super::super::auth::AccountAuth;
use super::body::error_body_detail;
use super::retry::{CancellableTimeout, run_cancellable_timeout};
use super::thumbnail::validate_media_key;
use super::{GoogleApi, PHOTOS_USER_AGENT, THUMBNAIL_BASE};

/// Timeout waiting for response headers from the video CDN (generous enough
/// for Google's on-the-fly transcoding `otf=1` cold start).
const VIDEO_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum idle time between consecutive chunks while streaming video bytes.
const VIDEO_CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum length accepted for a forwarded `Range` header.
const MAX_RANGE_HEADER_LEN: usize = 128;

/// Google Photos transcoded progressive MP4 quality tiers (`itag` codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoQuality {
    /// 1080p H.264/AAC MP4 (`=m37`).
    P1080,
    /// 720p H.264/AAC MP4 (`=m22`).
    P720,
    /// 360p H.264/AAC MP4 (`=m18`).
    P360,
}

impl VideoQuality {
    pub fn itag(self) -> &'static str {
        match self {
            Self::P1080 => "m37",
            Self::P720 => "m22",
            Self::P360 => "m18",
        }
    }

    /// Ordered list of tiers to try from highest plausible resolution down to
    /// 360p. Google returns `404` when a requested tier exceeds the video's
    /// source resolution (no upscaling), so callers fall back down this list.
    pub fn preference_order(width: Option<u64>, height: Option<u64>) -> &'static [Self] {
        match (width, height) {
            (Some(w), Some(h)) if w > 0 && h > 0 => {
                let long = w.max(h);
                let short = w.min(h);
                if long >= 1920 || short >= 1080 {
                    &[Self::P1080, Self::P720, Self::P360]
                } else if long >= 1280 || short >= 720 {
                    &[Self::P720, Self::P360]
                } else {
                    &[Self::P360]
                }
            }
            _ => &[Self::P1080, Self::P720, Self::P360],
        }
    }
}

/// Build the authenticated Google Photos transcoded video URL for `quality`.
pub fn video_url(
    base: &str,
    media_key: &str,
    quality: VideoQuality,
    content_version: u64,
) -> Result<String, OriginError> {
    validate_media_key(media_key)?;
    let mut url = format!(
        "{}/{media_key}=k-sg-{}",
        base.trim_end_matches('/'),
        quality.itag()
    );
    if content_version != 0 {
        url += &format!("-iv{content_version}");
    }
    Ok(url)
}

/// Result of attempting to open a video stream against a resolved CDN URL.
pub enum VideoStreamAttempt {
    /// Upstream returned a streamable `200`, `206`, or `416` response.
    Stream(VideoStream),
    /// The signed CDN URL was rejected (`401`/`403`/`404`/`410`), indicating
    /// the caller should evict its cached URL and re-resolve once.
    ExpiredOrMissing,
}

/// Validate a client-supplied `Range` header before forwarding it upstream.
pub fn validate_range_header(raw: &str) -> Result<&str, OriginError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_RANGE_HEADER_LEN
        || !trimmed.starts_with("bytes=")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'=' | b'-' | b',' | b' '))
    {
        return Err(OriginError::Upstream("invalid Range header".to_string()));
    }
    Ok(trimmed)
}

/// Validate that a `302` redirect `Location` from Google Photos points to an
/// allowed video CDN host (`https://*.googlevideo.com`, or the overridden test
/// server origin when `thumbnail_base` is non-default).
pub(super) fn validate_video_redirect_url(
    location: &str,
    thumbnail_base: &str,
) -> Result<String, OriginError> {
    let parsed = reqwest::Url::parse(location)
        .map_err(|_| OriginError::Upstream("invalid video redirect URL".to_string()))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OriginError::Upstream(
            "video redirect URL must not contain credentials".to_string(),
        ));
    }

    let Some(host) = parsed.host_str() else {
        return Err(OriginError::Upstream(
            "video redirect URL missing host".to_string(),
        ));
    };

    if parsed.scheme() == "https"
        && parsed.port_or_known_default() == Some(443)
        && is_allowed_googlevideo_host(host)
    {
        return Ok(parsed.to_string());
    }

    // Allow redirects to the same scheme/host/port as a custom test endpoint
    // (e.g. wiremock on `http://127.0.0.1:<port>`). Never active for production
    // `THUMBNAIL_BASE`.
    if thumbnail_base != THUMBNAIL_BASE
        && let Ok(base_url) = reqwest::Url::parse(thumbnail_base)
        && parsed.scheme() == base_url.scheme()
        && parsed.host_str() == base_url.host_str()
        && parsed.port_or_known_default() == base_url.port_or_known_default()
    {
        return Ok(parsed.to_string());
    }

    Err(OriginError::Upstream(format!(
        "disallowed video redirect target host: {host}"
    )))
}

fn is_allowed_googlevideo_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    let Some(prefix) = lower.strip_suffix(".googlevideo.com") else {
        return false;
    };
    !prefix.is_empty()
        && !prefix.starts_with('.')
        && !prefix.ends_with('.')
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
}

fn header_string(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Pull-based streaming body over a reqwest CDN response: polling it drives
/// `bytes_stream()` directly (no spawned pump, no pipe copy). Cancellation
/// (client disconnect drops the body; server drain cancels the token) and
/// the per-chunk idle timeout are polled alongside the body so a stalled or
/// draining stream yields `Err` — aborting the response — instead of a
/// clean EOF that would silently truncate the video.
struct VideoBodyStream {
    inner: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    cancelled: Pin<Box<dyn Future<Output = ()> + Send>>,
    idle: Pin<Box<tokio::time::Sleep>>,
    done: bool,
}

impl VideoBodyStream {
    fn new(resp: reqwest::Response, cancel: CancellationToken) -> Self {
        let token = cancel.clone();
        Self {
            inner: Box::pin(resp.bytes_stream()),
            cancelled: Box::pin(async move { token.cancelled().await }),
            idle: Box::pin(tokio::time::sleep(VIDEO_CHUNK_IDLE_TIMEOUT)),
            done: false,
        }
    }
}

impl Stream for VideoBodyStream {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.done {
            return Poll::Ready(None);
        }
        match self.cancelled.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.done = true;
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "video stream cancelled",
                ))));
            }
            Poll::Pending => {}
        }
        if self.idle.as_mut().poll(cx).is_ready() {
            self.done = true;
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "video CDN chunk idle timeout exceeded",
            ))));
        }
        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(bytes))) => {
                self.idle
                    .as_mut()
                    .reset(Instant::now() + VIDEO_CHUNK_IDLE_TIMEOUT);
                Poll::Ready(Some(Ok(bytes)))
            }
            Poll::Ready(Some(Err(err))) => {
                // Do not format `err`: reqwest errors can carry the signed
                // URL (with `sig`/`lsig` tokens).
                self.done = true;
                Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!(
                        "video CDN stream interrupted (timeout={}, decode={})",
                        err.is_timeout(),
                        err.is_decode()
                    ),
                ))))
            }
            Poll::Ready(None) => {
                self.done = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl GoogleApi {
    /// Resolve the highest available transcoded MP4 stream URL for `media_key`.
    ///
    /// Tries quality tiers from highest plausible resolution down to 360p,
    /// falling back on `404` when Google has not transcoded a higher tier.
    pub async fn resolve_video_stream_url(
        &self,
        auth: &AccountAuth,
        media_key: &str,
        width: Option<u64>,
        height: Option<u64>,
        content_version: u64,
        cancel: &CancellationToken,
    ) -> Result<(String, VideoQuality), OriginError> {
        let tiers = VideoQuality::preference_order(width, height);
        let deadline = Instant::now() + self.retry_policy.overall_deadline;
        for &quality in tiers {
            match self
                .resolve_video_tier(auth, media_key, quality, content_version, deadline, cancel)
                .await
            {
                Ok(signed_url) => return Ok((signed_url, quality)),
                Err(OriginError::NotFound) => continue,
                Err(err) => return Err(err),
            }
        }
        Err(OriginError::NotFound)
    }

    async fn resolve_video_tier(
        &self,
        auth: &AccountAuth,
        media_key: &str,
        quality: VideoQuality,
        content_version: u64,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<String, OriginError> {
        let url = video_url(
            &self.endpoints.thumbnail_base,
            media_key,
            quality,
            content_version,
        )?;
        let got = self
            .send_authenticated_get(auth, &url, deadline, cancel, "video resolve")
            .await?;
        let resp = got.resp;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED {
            return Err(OriginError::NeedsRelink);
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(OriginError::NotFound);
        }
        if status.is_redirection() {
            let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) else {
                return Err(OriginError::Upstream(
                    "video redirect missing Location header".to_string(),
                ));
            };
            return validate_video_redirect_url(loc, &self.endpoints.thumbnail_base);
        }
        if got.retry_after_exceeded_deadline {
            return Err(OriginError::Upstream(format!(
                "video resolve HTTP {status} before deadline"
            )));
        }
        let detail = error_body_detail(
            resp,
            deadline,
            self.retry_policy.per_attempt_timeout,
            cancel,
        )
        .await?;
        Err(OriginError::Upstream(format!(
            "video resolve unexpected HTTP {status}: {detail}"
        )))
    }

    /// Open a streaming HTTP GET against a resolved signed video CDN URL.
    ///
    /// Never attaches Google `Authorization` headers. Forwards an optional
    /// validated `Range` header and returns a pull-based body ([`VideoBodyStream`])
    /// with a per-chunk idle timeout; `cancel` aborts the body on drain.
    pub async fn open_video_stream(
        &self,
        signed_url: &str,
        range: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<VideoStreamAttempt, OriginError> {
        if cancel.is_cancelled() {
            return Err(OriginError::Cancelled);
        }

        let mut req = self
            .stream_client
            .get(signed_url)
            .header("user-agent", PHOTOS_USER_AGENT);
        if let Some(range_val) = range {
            let valid = validate_range_header(range_val)?;
            req = req.header("range", valid);
        }

        let resp = match run_cancellable_timeout(VIDEO_HEADER_TIMEOUT, cancel, req.send()).await {
            CancellableTimeout::Cancelled => return Err(OriginError::Cancelled),
            CancellableTimeout::TimedOut => {
                return Err(OriginError::Upstream(
                    "video CDN timed out waiting for headers".to_string(),
                ));
            }
            CancellableTimeout::Ready(Ok(resp)) => resp,
            CancellableTimeout::Ready(Err(err)) => {
                // Do not include `err` directly because reqwest::Error formats
                // the full signed URL (including `sig`/`lsig` tokens).
                return Err(OriginError::Upstream(format!(
                    "video CDN request failed (timeout={}, connect={})",
                    err.is_timeout(),
                    err.is_connect()
                )));
            }
        };

        let status = resp.status();
        if matches!(
            status,
            reqwest::StatusCode::UNAUTHORIZED
                | reqwest::StatusCode::FORBIDDEN
                | reqwest::StatusCode::NOT_FOUND
                | reqwest::StatusCode::GONE
        ) {
            return Ok(VideoStreamAttempt::ExpiredOrMissing);
        }

        if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
            let content_range = header_string(resp.headers(), "content-range");
            return Ok(VideoStreamAttempt::Stream(VideoStream {
                status: VideoStatus::RangeNotSatisfiable,
                content_type: None,
                content_length: Some(0),
                content_range,
                accept_ranges: Some("bytes".to_string()),
                body: Box::pin(tokio_util::io::ReaderStream::new(tokio::io::empty())),
            }));
        }

        let video_status = match status {
            reqwest::StatusCode::OK => VideoStatus::Ok,
            reqwest::StatusCode::PARTIAL_CONTENT => VideoStatus::PartialContent,
            other => {
                return Err(OriginError::Upstream(format!(
                    "video CDN returned unexpected HTTP {other}"
                )));
            }
        };

        let content_type = validate_video_content_type(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
        )?;
        let content_length = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let content_range = header_string(resp.headers(), "content-range");
        let accept_ranges = header_string(resp.headers(), "accept-ranges");

        Ok(VideoStreamAttempt::Stream(VideoStream {
            status: video_status,
            content_type: Some(content_type),
            content_length,
            content_range,
            accept_ranges,
            body: Box::pin(VideoBodyStream::new(resp, cancel.clone())),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preference_order_picks_highest_plausible_resolution() {
        assert_eq!(
            VideoQuality::preference_order(Some(3840), Some(2160)),
            &[VideoQuality::P1080, VideoQuality::P720, VideoQuality::P360]
        );
        assert_eq!(
            VideoQuality::preference_order(Some(1080), Some(1920)),
            &[VideoQuality::P1080, VideoQuality::P720, VideoQuality::P360]
        );
        assert_eq!(
            VideoQuality::preference_order(Some(1280), Some(720)),
            &[VideoQuality::P720, VideoQuality::P360]
        );
        assert_eq!(
            VideoQuality::preference_order(Some(640), Some(480)),
            &[VideoQuality::P360]
        );
        assert_eq!(
            VideoQuality::preference_order(None, None),
            &[VideoQuality::P1080, VideoQuality::P720, VideoQuality::P360]
        );
    }

    #[test]
    fn video_url_validates_media_key_and_formats_content_version() {
        assert_eq!(
            video_url(
                "https://ap2.googleusercontent.com/gpa",
                "AF1QipTest_1-2",
                VideoQuality::P1080,
                42
            ),
            Ok("https://ap2.googleusercontent.com/gpa/AF1QipTest_1-2=k-sg-m37-iv42".to_string())
        );
        assert_eq!(
            video_url(
                "https://ap2.googleusercontent.com/gpa/",
                "AF1QipTest",
                VideoQuality::P720,
                0
            ),
            Ok("https://ap2.googleusercontent.com/gpa/AF1QipTest=k-sg-m22".to_string())
        );
        assert!(video_url(THUMBNAIL_BASE, "../etc", VideoQuality::P360, 1).is_err());
    }

    #[test]
    fn redirect_validation_allows_https_googlevideo_and_blocks_ssrf() {
        assert!(
            validate_video_redirect_url(
                "https://rr1---sn-5uaeznel.googlevideo.com/videoplayback?id=1",
                THUMBNAIL_BASE
            )
            .is_ok()
        );
        assert!(
            validate_video_redirect_url(
                "https://rr1---sn-5uaeznel.googlevideo.com:8443/videoplayback?id=1",
                THUMBNAIL_BASE
            )
            .is_err()
        );
        assert!(
            validate_video_redirect_url(
                "http://rr1---sn-5uaeznel.googlevideo.com/videoplayback?id=1",
                THUMBNAIL_BASE
            )
            .is_err()
        );
        assert!(
            validate_video_redirect_url("https://evil.example.com/video.mp4", THUMBNAIL_BASE)
                .is_err()
        );
        assert!(
            validate_video_redirect_url(
                "https://googlevideo.com.evil.com/video.mp4",
                THUMBNAIL_BASE
            )
            .is_err()
        );
        assert!(
            validate_video_redirect_url("https://127.0.0.1/video.mp4", THUMBNAIL_BASE).is_err()
        );
        // Custom test base allows same-origin redirect for wiremock tests.
        assert!(
            validate_video_redirect_url(
                "http://127.0.0.1:45678/cdn/video.mp4",
                "http://127.0.0.1:45678/gpa"
            )
            .is_ok()
        );
        assert!(
            validate_video_redirect_url(
                "http://127.0.0.1:9999/cdn/video.mp4",
                "http://127.0.0.1:45678/gpa"
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn cancelled_video_body_stream_yields_error_not_eof() {
        let token = CancellationToken::new();
        token.cancel();
        struct Pending;
        impl Stream for Pending {
            type Item = Result<Bytes, reqwest::Error>;
            fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
                Poll::Pending
            }
        }
        let mut stream = VideoBodyStream {
            inner: Box::pin(Pending),
            cancelled: {
                let token = token.clone();
                Box::pin(async move { token.cancelled().await })
            },
            idle: Box::pin(tokio::time::sleep(Duration::from_secs(30))),
            done: false,
        };
        let item = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx))
            .await
            .expect("cancelled stream must yield an item, not EOF");
        let err = item.expect_err("cancelled stream must yield Err");
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn range_header_validation_accepts_byte_ranges_and_rejects_injection() {
        assert_eq!(validate_range_header("bytes=0-1023"), Ok("bytes=0-1023"));
        assert_eq!(validate_range_header("bytes=1024-"), Ok("bytes=1024-"));
        assert_eq!(validate_range_header("bytes=-500"), Ok("bytes=-500"));
        assert!(validate_range_header("items=0-10").is_err());
        assert!(validate_range_header("bytes=0-10\r\nX-Evil: 1").is_err());
        assert!(validate_range_header("").is_err());
    }
}
