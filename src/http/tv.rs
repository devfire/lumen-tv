//! TV API endpoints (all authenticated via [`DeviceAuth`]).
//!
//! - `GET /v1/me` — device identity, linked accounts + status, eligible photo count
//! - `GET /v1/slideshow/next?position=N&size=1080p` — deterministic next slide + bounded background prefetch
//! - `GET /v1/slideshow/prev?position=N&size=1080p` — deterministic previous slide
//! - `GET /v1/slideshow/peek?position=N&n=3&size=1080p` — look ahead up to 8 slides
//! - `GET /v1/albums` — albums visible to the device; slideshow endpoints
//!   accept `album_id` to restrict playback to one album
//! - `GET /v1/media/{id}/image?size=720p|1080p|4k` — account-scoped cached image bytes

use std::io;

use axum::Json;
use axum::body::Body;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::header::{
    ACCEPT_RANGES, AGE, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG,
    IF_NONE_MATCH, RANGE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tokio::fs::File;
use tokio_util::io::ReaderStream;

use crate::cache::CacheHit;
use crate::db::albums::AlbumRecord;
use crate::db::media::MediaRecord;
use crate::error::{AppError, AppResult};
use crate::providers::{
    ByteRangeHeader, MediaKind, MediaRef, OriginError, SizeBucket, VideoResponse,
};
use crate::slideshow::{self, SlideEntry};

use super::transfer_log::{MeteredReader, NewImageTransfer};
use super::{AppState, DeviceAuth};

static X_CACHE_HEADER: HeaderName = HeaderName::from_static("x-cache");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageQuery {
    /// Fixed size bucket (`720p`, `1080p`, or `4k`). Defaults to `1080p`.
    pub size: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlideQuery {
    /// Current slideshow position (optional: omitted starts from beginning/end).
    pub position: Option<u64>,
    /// Fixed size bucket (`720p`, `1080p`, or `4k`). Defaults to `1080p`.
    pub size: Option<String>,
    /// Restrict the slideshow to one album (from `GET /v1/albums`).
    pub album_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeekQuery {
    pub position: Option<u64>,
    /// Number of upcoming slides to return (default 3, server-capped at 8).
    pub n: Option<usize>,
    pub size: Option<String>,
    /// Restrict the peek to one album (from `GET /v1/albums`).
    pub album_id: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct MeResponse {
    pub device_id: i64,
    pub device_name: String,
    pub accounts: Vec<MeAccount>,
    pub item_count: u64,
}

#[derive(Debug, Serialize)]
pub struct MeAccount {
    pub id: i64,
    pub provider: &'static str,
    pub email: Option<String>,
    pub status: &'static str,
}

#[derive(Debug, Serialize)]
pub struct SlideItemDto {
    pub id: i64,
    pub kind: MediaKind,
    pub width: Option<i64>,
    pub height: Option<i64>,
    pub taken_at: i64,
    pub tz_offset: i64,
    pub location: Option<String>,
    pub image_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub video_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SlideResponse {
    pub position: u64,
    pub total: u64,
    pub item: SlideItemDto,
}

#[derive(Debug, Serialize)]
pub struct PeekEntryDto {
    pub position: u64,
    pub item: SlideItemDto,
}

#[derive(Debug, Serialize)]
pub struct PeekResponse {
    pub total: u64,
    pub items: Vec<PeekEntryDto>,
}

#[derive(Debug, Serialize)]
pub struct AlbumDto {
    pub id: i64,
    pub account_id: i64,
    /// Album title; `null` when the provider sent none.
    pub title: Option<String>,
    /// Slideshow-visible photos (eligible, deduplicated).
    pub item_count: u64,
    /// Provider-reported item count (includes videos and extra copies).
    pub provider_item_count: i64,
    /// Image URL for the album cover, when it has eligible photos.
    pub cover_image_url: Option<String>,
    /// Ms since epoch when the album was first seen by this server
    /// (providers send no album creation date).
    pub created_at: i64,
}

#[derive(Debug, Serialize)]
pub struct AlbumsResponse {
    pub albums: Vec<AlbumDto>,
}

/// Resolve an optional `album_id` query parameter to a visible album;
/// an unknown or unlinked album is `404`, matching slide semantics.
async fn resolve_album(
    state: &AppState,
    device_id: i64,
    album_id: Option<i64>,
) -> AppResult<Option<AlbumRecord>> {
    match album_id {
        None => Ok(None),
        Some(id) => state
            .db
            .get_album_for_device(crate::db::DeviceId(device_id), crate::db::AlbumId(id))
            .await?
            .map(Some)
            .ok_or(AppError::NotFound),
    }
}

/// `GET /v1/albums` — albums visible to the device, with slideshow counts.
pub async fn get_albums(
    State(state): State<AppState>,
    DeviceAuth(device): DeviceAuth,
) -> AppResult<Json<AlbumsResponse>> {
    let summaries = state
        .db
        .list_albums_for_device(crate::db::DeviceId(device.id))
        .await?;
    let albums = summaries
        .into_iter()
        .map(|s| AlbumDto {
            id: s.album.id,
            account_id: s.album.account_id,
            title: s.album.title,
            item_count: s.eligible_count,
            provider_item_count: s.album.provider_item_count,
            cover_image_url: s
                .cover_media_id
                .map(|id| format!("/v1/media/{id}/image?size=720p")),
            created_at: s.album.created_at,
        })
        .collect();
    Ok(Json(AlbumsResponse { albums }))
}

fn parse_bucket(raw: Option<&str>) -> AppResult<SizeBucket> {
    match raw {
        None => Ok(SizeBucket::P1080),
        Some(s) => SizeBucket::parse(s).ok_or_else(|| {
            AppError::BadRequest(format!(
                "invalid size bucket {s:?}; expected 720p, 1080p, or 4k"
            ))
        }),
    }
}

fn slide_item_dto(rec: &MediaRecord, bucket: SizeBucket) -> SlideItemDto {
    let video_url = match rec.kind {
        MediaKind::Video => Some(format!("/v1/media/{}/video", rec.id)),
        MediaKind::Photo | MediaKind::Other => None,
    };
    SlideItemDto {
        id: rec.id,
        kind: rec.kind,
        width: rec.width,
        height: rec.height,
        taken_at: rec.taken_at,
        tz_offset: rec.tz_offset,
        location: rec.location_name.clone(),
        image_url: format!("/v1/media/{}/image?size={}", rec.id, bucket.as_str()),
        video_url,
    }
}

fn slide_entry_to_peek(entry: &SlideEntry, bucket: SizeBucket) -> PeekEntryDto {
    PeekEntryDto {
        position: entry.position,
        item: slide_item_dto(&entry.item, bucket),
    }
}

/// `GET /v1/me` — authenticated device info, linked accounts, and photo count.
pub async fn get_me(
    State(state): State<AppState>,
    DeviceAuth(device): DeviceAuth,
) -> AppResult<Json<MeResponse>> {
    let accounts = state.db.device_accounts(device.id).await?;
    let item_count = state.db.count_eligible_photos(device.id).await?;
    let accounts = accounts
        .into_iter()
        .map(|a| MeAccount {
            id: a.id,
            provider: a.provider.as_str(),
            email: a.email,
            status: a.status.as_str(),
        })
        .collect();
    Ok(Json(MeResponse {
        device_id: device.id,
        device_name: device.name,
        accounts,
        item_count,
    }))
}

/// `GET /v1/slideshow/next?position=N&size=1080p`
pub async fn get_slideshow_next(
    State(state): State<AppState>,
    DeviceAuth(device): DeviceAuth,
    query: Result<Query<SlideQuery>, QueryRejection>,
) -> AppResult<Json<SlideResponse>> {
    let Query(query) = query.map_err(|e| AppError::BadRequest(e.body_text()))?;
    let bucket = parse_bucket(query.size.as_deref())?;

    let album = resolve_album(&state, device.id, query.album_id).await?;
    let next = slideshow::next_slide(
        &state.db,
        &device,
        query.position,
        slideshow::PREFETCH_LOOKAHEAD,
        album.as_ref(),
    )
    .await?
    .ok_or(AppError::NotFound)?;

    // Fire-and-forget bounded prefetch for the upcoming items at the same
    // bucket; never blocks the HTTP response.
    let prefetch_items: Vec<(MediaRef, SizeBucket)> = next
        .prefetch
        .iter()
        .map(|rec| (MediaRef::from(rec), bucket))
        .collect();
    if !prefetch_items.is_empty() {
        state.cache.prefetch(prefetch_items);
    }

    Ok(Json(SlideResponse {
        position: next.current.position,
        total: next.total,
        item: slide_item_dto(&next.current.item, bucket),
    }))
}

/// `GET /v1/slideshow/prev?position=N&size=1080p`
pub async fn get_slideshow_prev(
    State(state): State<AppState>,
    DeviceAuth(device): DeviceAuth,
    query: Result<Query<SlideQuery>, QueryRejection>,
) -> AppResult<Json<SlideResponse>> {
    let Query(query) = query.map_err(|e| AppError::BadRequest(e.body_text()))?;
    let bucket = parse_bucket(query.size.as_deref())?;

    let album = resolve_album(&state, device.id, query.album_id).await?;
    let (entry, total) = slideshow::prev_slide(&state.db, &device, query.position, album.as_ref())
        .await?
        .ok_or(AppError::NotFound)?;

    Ok(Json(SlideResponse {
        position: entry.position,
        total,
        item: slide_item_dto(&entry.item, bucket),
    }))
}

/// `GET /v1/slideshow/peek?position=N&n=3&size=1080p` (`n` capped `<= 8` server-side)
pub async fn get_slideshow_peek(
    State(state): State<AppState>,
    DeviceAuth(device): DeviceAuth,
    query: Result<Query<PeekQuery>, QueryRejection>,
) -> AppResult<Json<PeekResponse>> {
    let Query(query) = query.map_err(|e| AppError::BadRequest(e.body_text()))?;
    let bucket = parse_bucket(query.size.as_deref())?;
    let n = query
        .n
        .unwrap_or(slideshow::DEFAULT_PEEK)
        .min(slideshow::MAX_PEEK);

    let album = resolve_album(&state, device.id, query.album_id).await?;
    let (entries, total) =
        slideshow::peek_slides(&state.db, &device, query.position, n, album.as_ref()).await?;
    let items = entries
        .iter()
        .map(|entry| slide_entry_to_peek(entry, bucket))
        .collect();

    Ok(Json(PeekResponse { total, items }))
}

/// `GET /v1/media/{id}/image?size=720p|1080p|4k`
pub async fn get_media_image(
    State(state): State<AppState>,
    DeviceAuth(device): DeviceAuth,
    path: Result<Path<i64>, PathRejection>,
    query: Result<Query<ImageQuery>, QueryRejection>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let Path(media_id) = path.map_err(|e| AppError::BadRequest(e.body_text()))?;
    let Query(query) = query.map_err(|e| AppError::BadRequest(e.body_text()))?;
    let bucket = parse_bucket(query.size.as_deref())?;

    let record = state
        .db
        .get_media_item(media_id)
        .await?
        .ok_or(AppError::NotFound)?;
    if !record.is_slideshow_eligible() {
        return Err(AppError::NotFound);
    }
    if !state
        .db
        .device_can_access_account(
            crate::db::DeviceId(device.id),
            crate::db::AccountId(record.account_id),
        )
        .await?
    {
        return Err(AppError::NotFound);
    }
    let media_ref = MediaRef::from(&record);

    let mut hit = state
        .cache
        .get_or_fetch(&media_ref, bucket)
        .await
        .map_err(AppError::from)?;

    let if_none_match = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok());
    if let Some(inm) = if_none_match
        && etag_matches(inm, &hit.etag)
    {
        return build_not_modified(&hit);
    }

    // Open the committed content-addressed file (`<key>-<etag>.jpg`) for
    // streaming. Because the path commits to both `content_type` and raw bytes,
    // a concurrent refresh with a different representation writes to a distinct
    // path and can never mismatch this hit's ETag/Content-Type. If refresh or
    // GC unlinked the old path between `get_or_fetch` and `open`, refetch once
    // cleanly so headers and body both describe the new representation.
    let file = match File::open(&hit.path).await {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            hit = state
                .cache
                .get_or_fetch(&media_ref, bucket)
                .await
                .map_err(AppError::from)?;
            if let Some(inm) = if_none_match
                && etag_matches(inm, &hit.etag)
            {
                return build_not_modified(&hit);
            }
            File::open(&hit.path).await?
        }
        Err(err) => return Err(AppError::Io(err)),
    };

    // Derive Content-Length from the opened file handle itself rather than
    // `hit.bytes` so a concurrent TTL refresh atomically renaming a differently-
    // sized file onto `hit.path` before `File::open` cannot mismatch the body
    // streamed by `ReaderStream`.
    let content_length = file.metadata().await?.len();

    let transfer_log = state.transfer_log.clone();
    let clock = state.clock.clone();
    let device_id = device.id;
    let device_name = device.name;
    let cache_status = hit.status;

    let metered = MeteredReader::with_expected_bytes(file, content_length, move |metrics| {
        let duration_us = u64::try_from(metrics.elapsed.as_micros()).unwrap_or(u64::MAX);
        transfer_log.record(NewImageTransfer {
            timestamp_ms: clock.now_ms(),
            device_id,
            device_name,
            media_id,
            size_bucket: bucket,
            cache_status,
            file_bytes: content_length,
            bytes_sent: metrics.bytes_sent,
            duration_us,
            completed: metrics.completed,
        });
    });

    let stream = ReaderStream::new(metered);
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
    resp_headers.insert(CONTENT_LENGTH, HeaderValue::from(content_length));
    Ok(resp)
}

fn map_video_origin_error(err: OriginError) -> AppError {
    match err {
        OriginError::NotFound => AppError::NotFound,
        OriginError::NeedsRelink => AppError::NeedsRelink,
        OriginError::Cancelled => AppError::Cancelled,
        OriginError::InvalidContentType(ct) => {
            AppError::Upstream(format!("video origin returned invalid content-type: {ct}"))
        }
        OriginError::TooLarge { max_bytes } => {
            AppError::PayloadTooLarge(format!("video exceeded {max_bytes} bytes"))
        }
        OriginError::Upstream(msg) => AppError::Upstream(msg),
    }
}

/// `GET /v1/media/{id}/video` — account-scoped Range-capable video stream at
/// the highest transcoded resolution available from the provider.
pub async fn get_media_video(
    State(state): State<AppState>,
    DeviceAuth(device): DeviceAuth,
    path: Result<Path<i64>, PathRejection>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let Path(media_id) = path.map_err(|e| AppError::BadRequest(e.body_text()))?;

    let range = match headers.get(RANGE) {
        None => None,
        Some(raw) => {
            let s = raw.to_str().map_err(|_| {
                AppError::BadRequest("Range header must be valid ASCII".to_string())
            })?;
            let valid = ByteRangeHeader::parse(s)
                .map_err(|_| AppError::BadRequest("invalid Range header".to_string()))?;
            Some(valid)
        }
    };

    let record = state
        .db
        .get_media_item(media_id)
        .await?
        .ok_or(AppError::NotFound)?;
    if !record.is_slideshow_eligible() || record.kind != MediaKind::Video {
        return Err(AppError::NotFound);
    }
    if !state
        .db
        .device_can_access_account(
            crate::db::DeviceId(device.id),
            crate::db::AccountId(record.account_id),
        )
        .await?
    {
        return Err(AppError::NotFound);
    }

    let Some(video_origin) = state.video_origin.as_ref() else {
        return Err(AppError::NotFound);
    };

    let media_ref = MediaRef::from(&record);
    let cancel = state.shutdown_token();
    let stream = video_origin
        .stream_video(&media_ref, range.as_ref(), &cancel)
        .await
        .map_err(map_video_origin_error)?;

    let mut resp = match stream {
        VideoResponse::Stream {
            partial,
            content_type,
            content_length,
            content_range,
            accept_ranges,
            body,
        } => {
            let status = if partial {
                StatusCode::PARTIAL_CONTENT
            } else {
                StatusCode::OK
            };
            let mut resp = Response::new(Body::from_stream(body));
            *resp.status_mut() = status;
            let resp_headers = resp.headers_mut();
            resp_headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_str(&content_type).map_err(|_| {
                    AppError::Internal("video content-type is not a valid HTTP header".to_string())
                })?,
            );
            if let Some(len) = content_length {
                resp_headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
            }
            if let Some(cr) = content_range
                && let Ok(val) = HeaderValue::from_str(&cr)
            {
                resp_headers.insert(CONTENT_RANGE, val);
            }
            let accept_ranges = accept_ranges.as_deref().unwrap_or("bytes");
            if let Ok(val) = HeaderValue::from_str(accept_ranges) {
                resp_headers.insert(ACCEPT_RANGES, val);
            }
            resp
        }
        VideoResponse::RangeNotSatisfiable { content_range } => {
            let mut resp = Response::new(Body::empty());
            *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
            let resp_headers = resp.headers_mut();
            resp_headers.insert(CONTENT_LENGTH, HeaderValue::from(0u64));
            resp_headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Some(cr) = content_range
                && let Ok(val) = HeaderValue::from_str(&cr)
            {
                resp_headers.insert(CONTENT_RANGE, val);
            }
            resp
        }
    };
    let resp_headers = resp.headers_mut();
    resp_headers.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    resp_headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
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
        if let Some(inner) = stripped.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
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
