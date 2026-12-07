//! TV API endpoints.
//!
//! Step 4 provides `GET /v1/media/{id}/image` backed by [`PassThroughCache`]
//! with full HTTP cache semantics (`ETag`, `Cache-Control`, `Age`, `X-Cache`,
//! `If-None-Match` -> `304 Not Modified`, `X-Content-Type-Options: nosniff`).
//! Step 5 layers `DeviceAuth` + account scoping and adds `/v1/me` and
//! `/v1/slideshow/*`.

use std::io;

use axum::body::Body;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::header::{
    AGE, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_NONE_MATCH, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use tokio::fs::File;
use tokio_util::io::ReaderStream;

use crate::cache::CacheHit;
use crate::error::{AppError, AppResult};
use crate::providers::{MediaRef, SizeBucket};

use super::AppState;

static X_CACHE_HEADER: HeaderName = HeaderName::from_static("x-cache");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageQuery {
    /// Fixed size bucket (`720p`, `1080p`, or `4k`). Defaults to `1080p`.
    pub size: Option<String>,
}

/// `GET /v1/media/{id}/image?size=720p|1080p|4k`
pub async fn get_media_image(
    State(state): State<AppState>,
    path: Result<Path<i64>, PathRejection>,
    query: Result<Query<ImageQuery>, QueryRejection>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let Path(media_id) = path.map_err(|e| AppError::BadRequest(e.body_text()))?;
    let Query(query) = query.map_err(|e| AppError::BadRequest(e.body_text()))?;

    let bucket = match query.size.as_deref() {
        None => SizeBucket::P1080,
        Some(raw) => SizeBucket::parse(raw).ok_or_else(|| {
            AppError::BadRequest(format!(
                "invalid size bucket {raw:?}; expected 720p, 1080p, or 4k"
            ))
        })?,
    };

    let record = state
        .db
        .get_media_item(media_id)
        .await?
        .ok_or(AppError::NotFound)?;
    if record.is_locked {
        return Err(AppError::NotFound);
    }
    let media_ref = MediaRef::try_from(&record)?;

    let mut hit = state
        .cache
        .get_or_fetch(&media_ref, bucket)
        .await
        .map_err(AppError::from)?;

    let if_none_match = headers
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    if let Some(inm) = if_none_match
        && etag_matches(inm, &hit.etag)
    {
        return build_not_modified(&hit);
    }

    // Open the committed file for streaming. If GC unlinked the path in the
    // narrow window between get_or_fetch and open, refetch once cleanly.
    let file = match File::open(&hit.path).await {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            hit = state
                .cache
                .get_or_fetch(&media_ref, bucket)
                .await
                .map_err(AppError::from)?;
            File::open(&hit.path).await?
        }
        Err(err) => return Err(AppError::Io(err)),
    };

    let stream = ReaderStream::new(file);
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    let resp_headers = resp.headers_mut();
    insert_cache_headers(resp_headers, &hit)?;
    resp_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_str(&hit.content_type).map_err(|_| {
            AppError::Internal("cached content-type is not a valid HTTP header".to_string())
        })?,
    );
    resp_headers.insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&hit.bytes.to_string())
            .map_err(|_| AppError::Internal("invalid content-length header".to_string()))?,
    );
    Ok(resp)
}

fn build_not_modified(hit: &CacheHit) -> AppResult<Response> {
    let mut resp = StatusCode::NOT_MODIFIED.into_response();
    insert_cache_headers(resp.headers_mut(), hit)?;
    Ok(resp)
}

fn insert_cache_headers(headers: &mut HeaderMap, hit: &CacheHit) -> AppResult<()> {
    let etag_val = format!("\"{}\"", hit.etag);
    headers.insert(
        ETAG,
        HeaderValue::from_str(&etag_val)
            .map_err(|_| AppError::Internal("invalid ETag header".to_string()))?,
    );
    let cache_control = format!("private, max-age={}", hit.ttl_secs);
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_str(&cache_control)
            .map_err(|_| AppError::Internal("invalid Cache-Control header".to_string()))?,
    );
    headers.insert(
        AGE,
        HeaderValue::from_str(&hit.age_secs.to_string())
            .map_err(|_| AppError::Internal("invalid Age header".to_string()))?,
    );
    headers.insert(
        X_CACHE_HEADER.clone(),
        HeaderValue::from_static(hit.status.as_header_value()),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    Ok(())
}

/// RFC 9110 weak comparison for `If-None-Match` on `GET`/`HEAD`.
/// Matches `*`, quoted `"<etag>"`, or weak `W/"<etag>"` in a comma-separated list.
fn etag_matches(header_value: &str, expected_raw: &str) -> bool {
    for candidate in header_value.split(',') {
        let token = candidate.trim();
        if token == "*" {
            return true;
        }
        let stripped = token.strip_prefix("W/").unwrap_or(token);
        if let Some(inner) = stripped
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            && inner == expected_raw
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_matching_handles_strong_weak_list_and_wildcard() {
        assert!(etag_matches("\"abc123\"", "abc123"));
        assert!(etag_matches("W/\"abc123\"", "abc123"));
        assert!(etag_matches("\"other\", W/\"abc123\", \"more\"", "abc123"));
        assert!(etag_matches("*", "abc123"));
        assert!(!etag_matches("\"other\"", "abc123"));
        assert!(!etag_matches("abc123", "abc123"));
        assert!(!etag_matches("", "abc123"));
    }
}
