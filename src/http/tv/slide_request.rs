//! The preamble shared by the `GET /v1/slideshow/*` endpoints, as an extractor.

use axum::extract::{FromRequestParts, Query};
use axum::http::request::Parts;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::db::AlbumId;
use crate::db::albums::AlbumRecord;
use crate::db::devices::Device;
use crate::error::{AppError, AppResult};
use crate::providers::SizeBucket;

use super::super::{AppState, DeviceAuth};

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

/// Query parameters of a slideshow endpoint.
pub trait SlideParams: DeserializeOwned + Send {
    /// The `size` and `album_id` parameters, which every endpoint accepts.
    fn scope(&self) -> (Option<&str>, Option<i64>);
}

impl SlideParams for SlideQuery {
    fn scope(&self) -> (Option<&str>, Option<i64>) {
        (self.size.as_deref(), self.album_id)
    }
}

impl SlideParams for PeekQuery {
    fn scope(&self) -> (Option<&str>, Option<i64>) {
        (self.size.as_deref(), self.album_id)
    }
}

/// An authenticated slideshow request whose size bucket and album restriction
/// are already validated against the device.
pub struct SlideRequest<Q = SlideQuery> {
    pub device: Device,
    pub bucket: SizeBucket,
    pub album: Option<AlbumRecord>,
    pub query: Q,
}

impl<Q: SlideParams> FromRequestParts<AppState> for SlideRequest<Q> {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let DeviceAuth(device) = DeviceAuth::from_request_parts(parts, state).await?;
        let Query(query) = Query::<Q>::from_request_parts(parts, state)
            .await
            .map_err(|e| AppError::BadRequest(e.body_text()))?;
        let (size, album_id) = query.scope();
        let bucket = parse_bucket(size)?;
        // An unknown or unlinked album is `404`, matching slide semantics.
        let album = match album_id {
            None => None,
            Some(id) => Some(
                state
                    .db
                    .get_album_for_device(device.device_id(), AlbumId(id))
                    .await?
                    .ok_or(AppError::NotFound)?,
            ),
        };
        Ok(Self {
            device,
            bucket,
            album,
            query,
        })
    }
}

pub fn parse_bucket(raw: Option<&str>) -> AppResult<SizeBucket> {
    match raw {
        None => Ok(SizeBucket::P1080),
        Some(s) => SizeBucket::parse(s).ok_or_else(|| {
            AppError::BadRequest(format!(
                "invalid size bucket {s:?}; expected 720p, 1080p, or 4k"
            ))
        }),
    }
}
