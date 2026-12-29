//! Thumbnail/image streaming fetch and media-key URL validation.

use tokio::io::AsyncWrite;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::providers::http::{Call, Sent};
use crate::providers::{FetchMeta, OriginError};

use super::super::auth::AccountAuth;
use super::GoogleApi;
use super::body::error_body_detail;

pub(super) const MAX_MEDIA_KEY_LEN: usize = 512;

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
        let mut call = Call::new(
            "thumbnail request",
            policy,
            Instant::now() + policy.overall_deadline,
            cancel,
        );
        let Sent {
            resp,
            deadline_exceeded,
        } = self
            .send_authenticated_get(&mut call, auth, &url, cancel)
            .await?;
        let status = resp.status();
        if matches!(status.as_u16(), 404 | 410) {
            return Err(OriginError::NotFound);
        }
        if deadline_exceeded {
            let detail = error_body_detail(&call, resp).await?;
            return Err(OriginError::Upstream(format!(
                "thumbnail fetch returned HTTP {status} for media key {media_key} (Retry-After exceeds deadline): {detail}"
            )));
        }
        if !status.is_success() {
            let detail = error_body_detail(&call, resp).await?;
            return Err(OriginError::Upstream(format!(
                "thumbnail fetch returned HTTP {status} for media key {media_key}: {detail}"
            )));
        }
        call.stream_image(resp, max_bytes, out).await
    }
}
