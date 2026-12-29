//! End-to-end HTTP test for TV self-revoke (`DELETE /v1/me`): the calling
//! TV's bearer token stops working immediately, so a client sign-out can end
//! server-side access instead of only clearing its local copy.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::header::AUTHORIZATION;
use axum::http::{Method, Request, StatusCode};
use lumen_tv::cache::PassThroughCache;
use lumen_tv::config::CacheConfig;
use lumen_tv::db::Db;
use lumen_tv::http::{AppState, router};
use lumen_tv::providers::{FetchMeta, ImageOrigin, MediaRef, OriginError, SizeBucket};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

mod common;
use common::{ManualClock, TestDir};

struct StaticOrigin;

#[async_trait]
impl ImageOrigin for StaticOrigin {
    async fn fetch_image(
        &self,
        _item: &MediaRef,
        _size: SizeBucket,
        _max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
        _cancel: &CancellationToken,
    ) -> Result<FetchMeta, OriginError> {
        out.write_all(b"poster")
            .await
            .map_err(|e| OriginError::Upstream(e.to_string()))?;
        Ok(FetchMeta {
            content_type: "image/jpeg".to_string(),
            bytes: 6,
        })
    }
}

#[tokio::test]
async fn delete_me_revokes_the_calling_tv_token_immediately() {
    let dir = TestDir::new("lumen-me-revoke-http");
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        Arc::new(StaticOrigin),
        dir.path().to_path_buf(),
        CacheConfig::default(),
        clock,
    )
    .expect("cache lock");
    let state = AppState::builder(db.clone(), cache).build();

    let (_device, token) = db
        .create_device_direct("Living Room TV", &[], 1_000)
        .await
        .expect("device");
    let auth = format!("Bearer {}", token.expose());

    let me = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/me")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("me");
    assert_eq!(me.status(), StatusCode::OK);

    let revoked = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/v1/me")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("delete me");
    assert_eq!(revoked.status(), StatusCode::NO_CONTENT);

    // The same token is now rejected, for reads and for a second revoke.
    for method in [Method::GET, Method::DELETE] {
        let res = router(state.clone())
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri("/v1/me")
                    .header(AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("revoked me");
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
}
