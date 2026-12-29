//! Photo providers. One concrete implementation per source; linking flows stay
//! provider-specific, while synced items land in the shared `media_items`
//! table keyed by `(provider, provider_key)`.
//!
//! The [`ImageOrigin`] port trait decouples the image cache from concrete
//! upstream transports so providers know nothing about caching and tests can
//! drive the cache and HTTP stack with in-memory fakes.

pub mod amazon;
pub mod google;
pub mod http;
pub mod model;
pub mod sync;

use std::io;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::AsyncWrite;
use tokio_util::sync::CancellationToken;

use crate::db::media::MediaRecord;
use crate::error::AppError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Google,
    Amazon,
}

impl ProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Amazon => "amazon",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "google" => Some(Self::Google),
            "amazon" => Some(Self::Amazon),
            _ => None,
        }
    }
}

impl FromStr for ProviderKind {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| AppError::Internal(format!("unknown provider {s:?}")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    Photo,
    Video,
    Other,
}

impl MediaKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Photo => "photo",
            Self::Video => "video",
            Self::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "photo" => Some(Self::Photo),
            "video" => Some(Self::Video),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

impl FromStr for MediaKind {
    type Err = AppError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| AppError::Internal(format!("unknown media kind {s:?}")))
    }
}

/// Fixed image size buckets, which maximise cache
/// hits; the TV never invents arbitrary pixel sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SizeBucket {
    #[serde(rename = "720p")]
    P720,
    #[serde(rename = "1080p")]
    P1080,
    #[serde(rename = "4k")]
    P4k,
}

impl SizeBucket {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "720p" => Some(Self::P720),
            "1080p" => Some(Self::P1080),
            "4k" => Some(Self::P4k),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::P720 => "720p",
            Self::P1080 => "1080p",
            Self::P4k => "4k",
        }
    }

    /// (max_width, max_height) the bucket fits inside.
    pub fn max_dimensions(&self) -> (u64, u64) {
        match self {
            Self::P720 => (1280, 720),
            Self::P1080 => (1920, 1080),
            Self::P4k => (3840, 2160),
        }
    }

    /// Pixel size to request from the origin for an item of `width`x`height`:
    /// fit inside the bucket, preserve aspect, never upscale. Unknown item
    /// dimensions fall back to the full bucket.
    pub fn dimensions_for(&self, width: Option<u64>, height: Option<u64>) -> (u64, u64) {
        let (max_w, max_h) = self.max_dimensions();
        let (Some(w), Some(h)) = (width, height) else {
            return (max_w, max_h);
        };
        if w == 0 || h == 0 {
            return (max_w, max_h);
        }
        if w <= max_w && h <= max_h {
            return (w, h);
        }
        // Scale by the tighter ratio, integer math (values are photo
        // dimensions; the u128 intermediate cannot overflow).
        let scaled_w =
            u64::try_from(u128::from(w) * u128::from(max_h) / u128::from(h)).unwrap_or(u64::MAX);
        if scaled_w <= max_w {
            (scaled_w.max(1), max_h)
        } else {
            let scaled_h = u64::try_from(u128::from(h) * u128::from(max_w) / u128::from(w))
                .unwrap_or(u64::MAX);
            (max_w, scaled_h.max(1))
        }
    }
}

/// Provider-neutral handle to a synced media item needed to fetch its image
/// bytes and derive its cache key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRef {
    pub media_id: i64,
    pub account_id: i64,
    pub provider: ProviderKind,
    pub provider_key: String,
    pub content_version: u64,
    pub width: Option<u64>,
    pub height: Option<u64>,
}

impl From<&MediaRecord> for MediaRef {
    fn from(rec: &MediaRecord) -> Self {
        let content_version = rec.content_version.max(0).cast_unsigned();
        let width = rec.width.and_then(|v| u64::try_from(v).ok());
        let height = rec.height.and_then(|v| u64::try_from(v).ok());
        Self {
            media_id: rec.id,
            account_id: rec.account_id,
            provider: rec.provider,
            provider_key: rec.provider_key.clone(),
            content_version,
            width,
            height,
        }
    }
}

/// Metadata returned when an origin completes streaming an image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchMeta {
    /// Normalised `image/*` media type (parameters stripped, lowercase).
    pub content_type: String,
    /// Exact byte count written to the output stream.
    pub bytes: u64,
}

/// Failure modes of an origin image fetch. Typed so the cache can decide
/// whether to negatively cache (`NotFound`), surface an actionable relink
/// error (`NeedsRelink`), or fall back to a grace-window stale copy.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OriginError {
    #[error("origin item not found")]
    NotFound,
    #[error("account needs relink")]
    NeedsRelink,
    #[error("origin returned disallowed content-type: {0}")]
    InvalidContentType(String),
    #[error("origin image exceeded max size ({max_bytes} bytes)")]
    TooLarge { max_bytes: u64 },
    #[error("origin fetch cancelled")]
    Cancelled,
    #[error("origin fetch failed: {0}")]
    Upstream(String),
}

fn validate_media_type(raw: Option<&str>, expected_prefix: &str) -> Result<String, OriginError> {
    let raw = raw.ok_or_else(|| OriginError::InvalidContentType("<missing>".to_string()))?;
    let media_type = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let Some(subtype) = media_type.strip_prefix(expected_prefix) else {
        return Err(OriginError::InvalidContentType(media_type));
    };
    if subtype.is_empty()
        || subtype.len() > 64
        || !subtype
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.'))
    {
        return Err(OriginError::InvalidContentType(media_type));
    }
    Ok(media_type)
}

/// Validate and normalise an origin `Content-Type` header for cached images.
///
/// Accepts raster `image/*` media types only; explicitly rejects `svg`
/// subtypes because inline SVG can carry active script (XSS defense-in-depth).
pub fn validate_image_content_type(raw: Option<&str>) -> Result<String, OriginError> {
    let media_type = validate_media_type(raw, "image/")?;
    if media_type
        .strip_prefix("image/")
        .is_some_and(|subtype| subtype.contains("svg"))
    {
        return Err(OriginError::InvalidContentType(media_type));
    }
    Ok(media_type)
}

/// Validate and normalise an origin `Content-Type` header for streamed videos.
///
/// Accepts `video/*` media types only (parameters stripped, lowercase).
pub fn validate_video_content_type(raw: Option<&str>) -> Result<String, OriginError> {
    validate_media_type(raw, "video/")
}

/// Maximum length accepted for a forwarded Range header.
const MAX_RANGE_HEADER_LEN: usize = 128;

/// A validated client Range header: exactly one RFC 9110 byte range
/// (bytes=<start>-<end>, bytes=<start>-, or bytes=-<suffix>).
/// Parsed once at the HTTP boundary so downstream code forwards it verbatim
/// without re-validating the raw string. Multi-range, malformed,
/// reversed (start > end), and zero-suffix ranges are rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteRangeHeader(String);

impl ByteRangeHeader {
    pub fn parse(raw: &str) -> Result<Self, OriginError> {
        let err = || OriginError::Upstream("invalid Range header".to_string());
        let trimmed = raw.trim();
        if trimmed.len() > MAX_RANGE_HEADER_LEN {
            return Err(err());
        }
        let spec = trimmed.strip_prefix("bytes=").ok_or_else(err)?;
        let (start, end) = spec.split_once('-').ok_or_else(err)?;
        if end.contains('-') || end.contains(',') || start.contains(',') {
            return Err(err());
        }
        let parse_part = |s: &str| -> Result<Option<u64>, OriginError> {
            if s.is_empty() {
                return Ok(None);
            }
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err());
            }
            s.parse::<u64>().map(Some).map_err(|_| err())
        };
        let start = parse_part(start)?;
        let end = parse_part(end)?;
        match (start, end) {
            (None, None) | (None, Some(0)) => return Err(err()),
            (Some(s), Some(e)) if s > e => return Err(err()),
            (Some(_), None) | (Some(_), Some(_)) | (None, Some(_)) => {}
        }
        Ok(Self(format!("bytes={spec}")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Pull-based body of a stream variant of [`VideoResponse`]: each poll
/// drives one upstream chunk, and dropping it (client disconnect) drops
/// the upstream response. Upstream errors yield Err so the HTTP server
/// aborts the response instead of sending a clean EOF for a truncated body.
pub type VideoBody = Pin<Box<dyn Stream<Item = Result<Bytes, io::Error>> + Send>>;

/// Live streaming video response returned by [`VideoOrigin::stream_video`].
/// The Stream variant always carries a validated video content type and a
/// body; RangeNotSatisfiable carries neither (a 416 has no body), so the
/// illegal combinations of the former status-plus-Option-fields struct
/// are unrepresentable.
pub enum VideoResponse {
    Stream {
        /// True for 206 Partial Content, false for 200 OK.
        partial: bool,
        content_type: String,
        content_length: Option<u64>,
        content_range: Option<String>,
        accept_ranges: Option<String>,
        body: VideoBody,
    },
    RangeNotSatisfiable {
        content_range: Option<String>,
    },
}

/// Origin port for pass-through HTTP `Range`-capable video streaming.
///
/// Unlike [`ImageOrigin`], video streams bypass the photo disk cache and proxy
/// byte ranges directly from the provider's transcoded stream CDN.
#[async_trait]
pub trait VideoOrigin: Send + Sync {
    async fn stream_video(
        &self,
        item: &MediaRef,
        range: Option<&ByteRangeHeader>,
        cancel: &CancellationToken,
    ) -> Result<VideoResponse, OriginError>;
}

/// Origin port consumed by [`crate::cache::PassThroughCache`]. Implementations
/// stream raw image bytes into `out` and never deal with caching.
#[async_trait]
pub trait ImageOrigin: Send + Sync {
    async fn fetch_image(
        &self,
        item: &MediaRef,
        size: SizeBucket,
        max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
        cancel: &CancellationToken,
    ) -> Result<FetchMeta, OriginError>;
}

/// Dispatches [`ImageOrigin::fetch_image`] to the concrete provider matching
/// `item.provider`.
pub struct MultiProviderImageOrigin {
    google: Arc<dyn ImageOrigin>,
    amazon: Arc<dyn ImageOrigin>,
}

impl MultiProviderImageOrigin {
    pub fn new(google: Arc<dyn ImageOrigin>, amazon: Arc<dyn ImageOrigin>) -> Self {
        Self { google, amazon }
    }
}

#[async_trait]
impl ImageOrigin for MultiProviderImageOrigin {
    async fn fetch_image(
        &self,
        item: &MediaRef,
        size: SizeBucket,
        max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
        cancel: &CancellationToken,
    ) -> Result<FetchMeta, OriginError> {
        match item.provider {
            ProviderKind::Google => {
                self.google
                    .fetch_image(item, size, max_bytes, out, cancel)
                    .await
            }
            ProviderKind::Amazon => {
                self.amazon
                    .fetch_image(item, size, max_bytes, out, cancel)
                    .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_scaling() {
        assert_eq!(
            SizeBucket::P1080.dimensions_for(Some(4000), Some(3000)),
            (1440, 1080)
        );
        assert_eq!(
            SizeBucket::P1080.dimensions_for(Some(3000), Some(1000)),
            (1920, 640)
        );
        assert_eq!(
            SizeBucket::P720.dimensions_for(Some(800), Some(600)),
            (800, 600)
        );
        assert_eq!(SizeBucket::P4k.dimensions_for(None, None), (3840, 2160));
        assert_eq!(SizeBucket::parse("1080p"), Some(SizeBucket::P1080));
        assert_eq!(SizeBucket::parse("bogus"), None);
    }

    #[test]
    fn content_type_validation_accepts_raster_and_rejects_svg_and_html() {
        assert_eq!(
            validate_image_content_type(Some("IMAGE/JPEG; charset=binary")),
            Ok("image/jpeg".to_string())
        );
        assert_eq!(
            validate_image_content_type(Some("image/webp")),
            Ok("image/webp".to_string())
        );
        assert!(validate_image_content_type(None).is_err());
        assert!(validate_image_content_type(Some("text/html")).is_err());
        assert!(validate_image_content_type(Some("image/svg+xml")).is_err());
        assert!(validate_image_content_type(Some("image/")).is_err());
        assert!(validate_image_content_type(Some("image/jpeg\r\nX-Injected: 1")).is_err());
    }

    #[test]
    fn video_content_type_validation_accepts_video_and_rejects_non_video() {
        assert_eq!(
            validate_video_content_type(Some("VIDEO/MP4; codecs=\"avc1.640028\"")),
            Ok("video/mp4".to_string())
        );
        assert_eq!(
            validate_video_content_type(Some("video/webm")),
            Ok("video/webm".to_string())
        );
        assert!(validate_video_content_type(None).is_err());
        assert!(validate_video_content_type(Some("image/png")).is_err());
        assert!(validate_video_content_type(Some("text/html")).is_err());
        assert!(validate_video_content_type(Some("video/")).is_err());
        assert!(validate_video_content_type(Some("video/mp4\r\nX-Injected: 1")).is_err());
    }

    #[test]
    fn byte_range_header_parses_single_ranges_and_rejects_malformed() {
        for ok in ["bytes=0-1023", "bytes=1024-", "bytes=-500", " bytes=0-0 "] {
            assert!(ByteRangeHeader::parse(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            "items=0-10",
            "bytes=",
            "bytes=abc",
            "bytes=0-10-20",
            "bytes=0-10, 20-30",
            "bytes=10-5",
            "bytes=-0",
            "bytes=0-10\r\nX-Evil: 1",
        ] {
            assert!(ByteRangeHeader::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            ByteRangeHeader::parse("bytes=0-1023")
                .expect("valid")
                .as_str(),
            "bytes=0-1023"
        );
    }
}
