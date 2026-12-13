//! End-to-end HTTP integration tests for Google Photos video streaming
//! (`GET /v1/slideshow/*` video DTOs + `GET /v1/media/{id}/video` Range proxy,
//! highest-resolution fallback, redirect auth stripping, URL cache reuse, and
//! device/account access control).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::http::header::{
    ACCEPT_RANGES, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    RANGE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{Method, Request, StatusCode};
use lumen_tv::cache::PassThroughCache;
use lumen_tv::config::CacheConfig;
use lumen_tv::crypto::{MasterKey, SecretText};
use lumen_tv::db::Db;
use lumen_tv::http::{AppState, router};
use lumen_tv::providers::google::api::{ApiEndpoints, GoogleApi, RetryPolicy};
use lumen_tv::providers::google::auth::{AuthEndpoints, GoogleAuth};
use lumen_tv::providers::google::{GoogleAuthCache, GoogleVideoOrigin};
use lumen_tv::providers::{FetchMeta, ImageOrigin, MediaRef, OriginError, SizeBucket};
use serde_json::Value;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

mod common;
use common::{ManualClock, TestDir};

struct StaticPosterOrigin(Vec<u8>);

#[async_trait]
impl ImageOrigin for StaticPosterOrigin {
    async fn fetch_image(
        &self,
        _item: &MediaRef,
        _size: SizeBucket,
        _max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
        _cancel: &CancellationToken,
    ) -> Result<FetchMeta, OriginError> {
        out.write_all(&self.0)
            .await
            .map_err(|e| OriginError::Upstream(e.to_string()))?;
        Ok(FetchMeta {
            content_type: "image/jpeg".to_string(),
            bytes: u64::try_from(self.0.len()).expect("len"),
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn insert_media(
    db: &Db,
    account_id: i64,
    provider: &str,
    provider_key: &str,
    dedup_key: &str,
    kind: &str,
    width: i64,
    height: i64,
    content_version: i64,
    is_trashed: bool,
) -> i64 {
    sqlx::query(
        "INSERT INTO media_items (account_id, provider, provider_key, dedup_key, kind, file_name, \
         width, height, size_bytes, taken_at, tz_offset, content_version, is_trashed, is_archived, \
         is_locked, is_favorite, updated_at) \
         VALUES (?, ?, ?, ?, ?, 'clip.mp4', ?, ?, 1024, 1700000000000, 0, ?, ?, 0, 0, 0, 1700000000000)",
    )
    .bind(account_id)
    .bind(provider)
    .bind(provider_key)
    .bind(dedup_key)
    .bind(kind)
    .bind(width)
    .bind(height)
    .bind(content_version)
    .bind(i64::from(is_trashed))
    .execute(db.pool())
    .await
    .expect("insert media")
    .last_insert_rowid()
}

fn mock_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
}

#[tokio::test]
async fn google_video_streams_highest_available_tier_with_range_and_auth_stripping() {
    let dir = TestDir::new("lumen-video-http");
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let key = Arc::new(MasterKey::generate().expect("key"));

    let mock = MockServer::start().await;

    // Mint bearer token once.
    Mock::given(method("POST"))
        .and(path("/bearer"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("Auth=test-bearer-123\nExpiry=9999999999\n"),
        )
        .expect(1)
        .mount(&mock)
        .await;

    // 1080p (=m37) is missing (404), so origin must fall back to 720p (=m22).
    Mock::given(method("GET"))
        .and(path("/gpa/AF1QipVideo1=k-sg-m37-iv7"))
        .and(header("authorization", "Bearer test-bearer-123"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&mock)
        .await;

    let cdn_url = format!("{}/cdn/videoplayback?sig=secret-token", mock.uri());
    Mock::given(method("GET"))
        .and(path("/gpa/AF1QipVideo1=k-sg-m22-iv7"))
        .and(header("authorization", "Bearer test-bearer-123"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", cdn_url.as_str()))
        // Must only resolve ONCE; second Range request reuses the cached CDN URL.
        .expect(1)
        .mount(&mock)
        .await;

    let full_video = b"0000ftypmp42-0123456789abcdefghijklmnopqrstuvwxyz";
    let slice_0_11 = &full_video[0..12];
    let slice_12_23 = &full_video[12..24];

    // CDN serves Range 0-11 (206) and MUST NOT receive Authorization header.
    Mock::given(method("GET"))
        .and(path("/cdn/videoplayback"))
        .and(header("range", "bytes=0-11"))
        .respond_with(move |req: &wiremock::Request| {
            assert!(
                !req.headers.contains_key("authorization"),
                "Authorization header must never be sent to CDN"
            );
            ResponseTemplate::new(206)
                .insert_header("content-type", "video/mp4")
                .insert_header("accept-ranges", "bytes")
                .insert_header(
                    "content-range",
                    format!("bytes 0-11/{}", full_video.len()),
                )
                .set_body_bytes(slice_0_11.to_vec())
        })
        .expect(1)
        .mount(&mock)
        .await;

    // Second Range request reuses cached CDN URL.
    Mock::given(method("GET"))
        .and(path("/cdn/videoplayback"))
        .and(header("range", "bytes=12-23"))
        .respond_with(move |req: &wiremock::Request| {
            assert!(!req.headers.contains_key("authorization"));
            ResponseTemplate::new(206)
                .insert_header("content-type", "video/mp4")
                .insert_header("accept-ranges", "bytes")
                .insert_header(
                    "content-range",
                    format!("bytes 12-23/{}", full_video.len()),
                )
                .set_body_bytes(slice_12_23.to_vec())
        })
        .expect(1)
        .mount(&mock)
        .await;

    let google_acct = db
        .upsert_google_account(
            &key,
            "user@example.com",
            &SecretText::new("master-tok"),
            "android-1",
        )
        .await
        .expect("google account");
    let amazon_acct = db
        .upsert_amazon_account(
            &key,
            "amz@example.com",
            &SecretText::new("{\"session-id\":\"s\",\"ubid-main\":\"u\",\"at-main\":\"a\"}"),
        )
        .await
        .expect("amazon account");

    let photo_id = insert_media(
        &db,
        google_acct.id,
        "google",
        "AF1QipPhoto1",
        "dp1",
        "photo",
        1920,
        1080,
        1,
        false,
    )
    .await;
    let video_id = insert_media(
        &db,
        google_acct.id,
        "google",
        "AF1QipVideo1",
        "dv1",
        "video",
        1920,
        1080,
        7,
        false,
    )
    .await;
    let trashed_video_id = insert_media(
        &db,
        google_acct.id,
        "google",
        "AF1QipVideoTrashed",
        "dv2",
        "video",
        1920,
        1080,
        1,
        true,
    )
    .await;
    let amazon_video_id = insert_media(
        &db,
        amazon_acct.id,
        "amazon",
        "amz-vid-1",
        "damz1",
        "video",
        1920,
        1080,
        1,
        false,
    )
    .await;

    let (_dev1, dev1_token) = db
        .create_device_direct("Living Room TV", &[google_acct.id, amazon_acct.id], 1_000)
        .await
        .expect("dev1");
    let (_dev2, dev2_token) = db
        .create_device_direct("Bedroom TV", &[amazon_acct.id], 1_000)
        .await
        .expect("dev2");

    let auth = GoogleAuth::with_parts(
        mock_http_client(),
        AuthEndpoints::under_base(&mock.uri()),
    );
    let auth_cache = Arc::new(GoogleAuthCache::new(db.clone(), Arc::clone(&key), auth));
    let api = GoogleApi::with_parts(
        mock_http_client(),
        mock_http_client(),
        ApiEndpoints {
            library: format!("{}/library", mock.uri()),
            thumbnail_base: format!("{}/gpa", mock.uri()),
        },
    )
    .with_retry_policy(RetryPolicy::default());

    let video_origin = Arc::new(GoogleVideoOrigin::with_auth_cache(
        db.clone(),
        auth_cache,
        api,
    ));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        Arc::new(StaticPosterOrigin(b"JPEG-POSTER".to_vec())),
        dir.path().to_path_buf(),
        CacheConfig::default(),
        clock,
    );
    let state = AppState::new(db.clone(), cache).with_video_origin(video_origin);

    // 1. Slideshow peek includes Google photo + Google video, excludes Amazon video & trashed video.
    let resp = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/slideshow/peek?n=5&size=1080p")
                .header(AUTHORIZATION, format!("Bearer {}", dev1_token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("peek");
    assert_eq!(resp.status(), StatusCode::OK);
    let peek_json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(peek_json["total"], 2);
    let items = peek_json["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);

    let video_item = items
        .iter()
        .find(|e| e["item"]["id"] == video_id)
        .expect("google video in slideshow");
    assert_eq!(video_item["item"]["kind"], "video");
    assert_eq!(
        video_item["item"]["video_url"],
        format!("/v1/media/{video_id}/video")
    );
    assert_eq!(
        video_item["item"]["image_url"],
        format!("/v1/media/{video_id}/image?size=1080p")
    );

    let photo_item = items
        .iter()
        .find(|e| e["item"]["id"] == photo_id)
        .expect("google photo in slideshow");
    assert_eq!(photo_item["item"]["kind"], "photo");
    assert!(photo_item["item"].get("video_url").is_none());

    // 2. Poster image endpoint works for Google video.
    let resp = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/media/{video_id}/image?size=1080p"))
                .header(AUTHORIZATION, format!("Bearer {}", dev1_token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("poster");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[CONTENT_TYPE], "image/jpeg");

    // 3. First Range request: resolves m37 (404) -> m22 (302) -> CDN 206.
    let resp = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/media/{video_id}/video"))
                .header(AUTHORIZATION, format!("Bearer {}", dev1_token.expose()))
                .header(RANGE, "bytes=0-11")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("video range 1");
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.headers()[CONTENT_TYPE], "video/mp4");
    assert_eq!(resp.headers()[ACCEPT_RANGES], "bytes");
    assert_eq!(
        resp.headers()[CONTENT_RANGE],
        format!("bytes 0-11/{}", full_video.len()).as_str()
    );
    assert_eq!(resp.headers()[CONTENT_LENGTH], "12");
    assert_eq!(resp.headers()[CACHE_CONTROL], "private, no-store");
    assert_eq!(resp.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
    let body1 = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
    assert_eq!(body1.as_ref(), slice_0_11);

    // 4. Second Range request reuses cached CDN URL (no extra /gpa resolve).
    let resp = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/media/{video_id}/video"))
                .header(AUTHORIZATION, format!("Bearer {}", dev1_token.expose()))
                .header(RANGE, "bytes=12-23")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("video range 2");
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    let body2 = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
    assert_eq!(body2.as_ref(), slice_12_23);

    // 5. Access control & error cases.
    // Unauthenticated -> 401.
    let resp = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/media/{video_id}/video"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Unlinked device -> 404.
    let resp = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/media/{video_id}/video"))
                .header(AUTHORIZATION, format!("Bearer {}", dev2_token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Photo requested on /video -> 404.
    let resp = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/media/{photo_id}/video"))
                .header(AUTHORIZATION, format!("Bearer {}", dev1_token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Trashed video -> 404.
    let resp = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/media/{trashed_video_id}/video"))
                .header(AUTHORIZATION, format!("Bearer {}", dev1_token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Amazon video (unsupported for streaming) -> 404.
    let resp = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/media/{amazon_video_id}/video"))
                .header(AUTHORIZATION, format!("Bearer {}", dev1_token.expose()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Malformed Range header -> 400.
    let resp = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/media/{video_id}/video"))
                .header(AUTHORIZATION, format!("Bearer {}", dev1_token.expose()))
                .header(RANGE, "items=0-10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}
