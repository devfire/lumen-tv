//! Google Photos library RPCs (`get_library_state`, `get_library_page_init`,
//! `get_library_page`) and the thumbnail/image fetch, over the generic wire
//! codec with committed request templates.
//!
//! Resilience: connect 5s / total 60s per call (library pages are large),
//! no redirects, response bodies capped (32 MiB library, 64 MiB image).
//! On HTTP 401 the bearer is refreshed once and the call retried once;
//! a second 401 (or a relink-class auth error) fails the call.

use std::time::Duration;

use crate::error::{AppError, AppResult};

use super::auth::AccountAuth;
use super::parse::{LibraryPage, parse_library_page};
use super::wire::patch_token;

const LIBRARY_ENDPOINT: &str =
    "https://photosdata-pa.googleapis.com/6439526531001121323/18047484249733410717";
const THUMBNAIL_BASE: &str = "https://ap2.googleusercontent.com/gpa";
const PHOTOS_USER_AGENT: &str = "com.google.android.apps.photos/49029607 (Linux; U; Android 9; en_US; Pixel XL; Build/PQ2A.190205.001; Cronet/127.0.6510.5) (gzip)";

const MAX_LIBRARY_BODY: usize = 32 * 1024 * 1024;
const MAX_IMAGE_BODY: usize = 64 * 1024 * 1024;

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
}

impl GoogleApi {
    pub fn new() -> AppResult<Self> {
        Ok(Self {
            client: http_client()?,
            endpoints: ApiEndpoints::default(),
        })
    }

    pub fn with_parts(client: reqwest::Client, endpoints: ApiEndpoints) -> Self {
        Self { client, endpoints }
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

    /// Fetch image bytes for a media key at an exact pixel size (the spike's
    /// verified URL shape). Step 4's cache owns streaming-to-disk; this
    /// bounded in-memory form backs tests and small fetches.
    pub async fn fetch_thumbnail(
        &self,
        auth: &AccountAuth,
        media_key: &str,
        width: u64,
        height: u64,
        content_version: u64,
    ) -> AppResult<(Vec<u8>, Option<String>)> {
        let url = thumbnail_url(
            &self.endpoints.thumbnail_base,
            media_key,
            width,
            height,
            content_version,
        );
        for attempt in 0..2 {
            let bearer = if attempt == 0 {
                auth.bearer().await.map_err(AppError::from)?
            } else {
                auth.refresh().await.map_err(AppError::from)?
            };
            let resp = self
                .client
                .get(&url)
                .header("authorization", format!("Bearer {}", bearer.expose()))
                .header("user-agent", PHOTOS_USER_AGENT)
                .send()
                .await
                .map_err(|e| AppError::Upstream(format!("thumbnail request failed: {e}")))?;
            let status = resp.status();
            if status.as_u16() == 401 && attempt == 0 {
                continue;
            }
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let bytes = read_capped(resp, MAX_IMAGE_BODY).await?;
            if !status.is_success() {
                return Err(AppError::Upstream(format!(
                    "thumbnail fetch returned HTTP {status}"
                )));
            }
            return Ok((bytes, content_type));
        }
        Err(AppError::Upstream(
            "thumbnail still unauthorized after bearer refresh".to_string(),
        ))
    }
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
    use super::*;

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
}
